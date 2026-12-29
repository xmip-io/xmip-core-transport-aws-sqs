//! Xmip's side: the four calls a Location makes, each one signed Query
//! request over one connection to the queue's own URL.
//!
//! A queue URL is the whole address — `https://sqs.eu-north-1.amazonaws.com/
//! 123456789012/orders` at AWS, `http://127.0.0.1:9324/queue/orders`
//! for a stand-in — so a request is a `POST` to its path at its authority,
//! and the `QueueUrl` parameter says it again as the API asks.

use std::fmt::{self, NumBuffer};
use std::time::Duration;

use transport::Presenting;
use transport::error::Result;

use aws::query::{self, parameter, text};
use aws::signing::Signer;
use codec::xml;
use http::endpoint::{Connections, Offer};
use net::Endpoint;
use net::http::{Request, Response};

/// The Query API version every request names.
pub const VERSION: &str = "2012-11-05";

/// The service both ends sign and admit a request for, the scope's second
/// half beside the region.
pub const SERVICE: &str = "sqs";

/// The most one `ReceiveMessage` hands back.
pub const MAX_MESSAGES: u8 = 10;

/// One message as it came off the queue. SQS carries its body as text;
/// here it is the bytes of that text, UTF-8, as Xmip carries a payload
/// (ADR-0038).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: String,
    pub receipt_handle: String,
    pub body: Vec<u8>,
    /// The `SenderId` system attribute: the account or principal that sent
    /// it, where the service recorded one.
    pub sender_id: Option<String>,
    /// The `ApproximateReceiveCount` system attribute: how many times it was
    /// received and not deleted, this one among them; one where the service
    /// did not say.
    pub received: u32,
}

/// The system attribute that names who sent a message.
const SENDER_ID: &str = "SenderId";

/// The system attribute that counts how often a message was received.
const RECEIVED: &str = "ApproximateReceiveCount";

/// One `<Message>`'s content, as a [`Message`].
fn message_of(message: &str) -> Result<Message> {
    let (mut sender_id, mut received) = (None, None);
    for attribute in xml::elements(message, "Attribute") {
        let content = attribute?.content();
        let value = xml::text(content, "Value")?;
        match xml::text(content, "Name")?.as_deref() {
            Some(SENDER_ID) => sender_id = value,
            Some(RECEIVED) => received = value.and_then(|count| count.parse().ok()),
            _ => {}
        }
    }
    Ok(Message {
        id: xml::text(message, "MessageId")?.unwrap_or_default(),
        receipt_handle: xml::text(message, "ReceiptHandle")?.unwrap_or_default(),
        body: xml::text(message, "Body")?.unwrap_or_default().into_bytes(),
        sender_id,
        received: received.unwrap_or(1),
    })
}

/// The queues of one region as a Location speaks to them, each request
/// signed for the queue URL it goes to.
#[derive(Clone)]
pub struct Client {
    region: String,
    access_key: String,
    /// The identity each request is signed by, its secret read as it is
    /// signed; unsigned where none is handed.
    presenting: Option<Presenting>,
    timeout: Option<Duration>,
    /// The connections kept to the service, shared with the transport
    /// that made this client.
    connections: Connections,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("region", &self.region)
            .field("access_key", &self.access_key)
            .field("presenting", &self.presenting)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Speak to queues in `region`, each request signed by the identity
    /// `presenting` holds, for `access_key` where it is the Location's own
    /// secret. A queue URL is the endpoint, so each request is signed for
    /// the channel its URL names.
    #[must_use]
    pub fn new(region: &str, access_key: &str, presenting: Option<Presenting>) -> Self {
        Self {
            region: region.to_string(),
            access_key: access_key.to_string(),
            presenting,
            timeout: None,
            connections: Connections::new(),
        }
    }

    /// Give up on an endpoint that stops answering after `timeout`; wait
    /// as long as the connection does where it is `None`.
    #[must_use]
    pub const fn timing_out_after(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Keep connections among `connections`, which the transport holds
    /// across every client it makes.
    #[must_use]
    pub fn sharing(mut self, connections: Connections) -> Self {
        self.connections = connections;
        self
    }

    /// Send `bytes` as one message to the queue at `queue_url`, and learn
    /// its id.
    ///
    /// SQS carries a body as text, so this is where the bytes become text:
    /// UTF-8 of the characters XML permits, or refused — never replaced.
    ///
    /// # Errors
    /// Where the bytes are not a message body, or the endpoint refused or
    /// could not be reached.
    pub fn send_message(&self, queue_url: &str, bytes: &[u8]) -> Result<String> {
        let body = text(bytes).map_err(|e| e.at("SQS carries a message body as text"))?;
        let parameters = [
            ("Action", "SendMessage"),
            ("Version", VERSION),
            ("QueueUrl", queue_url),
            ("MessageBody", body),
        ];
        let answer = self.call(queue_url, &parameters)?;
        Ok(xml::text(answer.text()?, "MessageId")?.unwrap_or_default())
    }

    /// Up to `most` messages, and [`MAX_MESSAGES`] at most, from the queue at
    /// `queue_url`,
    /// waiting `wait` seconds for one where none is there — long polling.
    ///
    /// # Errors
    /// Where the endpoint refused, could not be reached, or did not answer
    /// with messages.
    pub fn receive_message(&self, queue_url: &str, wait: u8, most: usize) -> Result<Vec<Message>> {
        let count = u8::try_from(most).map_or(MAX_MESSAGES, |most| most.clamp(1, MAX_MESSAGES));
        // Both numbers written on the stack, never allocated.
        let (mut count_text, mut wait_text) = (NumBuffer::new(), NumBuffer::new());
        let parameters = [
            ("Action", "ReceiveMessage"),
            ("Version", VERSION),
            ("QueueUrl", queue_url),
            ("MaxNumberOfMessages", count.format_into(&mut count_text)),
            ("WaitTimeSeconds", wait.format_into(&mut wait_text)),
            // Who sent each message, and how often it was received: system
            // attributes SQS records.
            ("AttributeName.1", SENDER_ID),
            ("AttributeName.2", RECEIVED),
        ];
        let answer = self.call(queue_url, &parameters)?;
        xml::elements(answer.text()?, "Message")
            .map(|message| message_of(message?.content()))
            .collect()
    }

    /// Delete the message `receipt_handle` was received with.
    ///
    /// # Errors
    /// Where the endpoint refused or could not be reached.
    pub fn delete_message(&self, queue_url: &str, receipt_handle: &str) -> Result<()> {
        let parameters = [
            ("Action", "DeleteMessage"),
            ("Version", VERSION),
            ("QueueUrl", queue_url),
            ("ReceiptHandle", receipt_handle),
        ];
        self.call(queue_url, &parameters).map(|_| ())
    }

    /// Make the message `receipt_handle` was received with visible again
    /// `after` so long — `ChangeMessageVisibility`, in whole seconds — rather
    /// than after the queue's visibility timeout: at once where it is zero.
    ///
    /// # Errors
    /// Where the endpoint refused or could not be reached.
    pub fn release_message(
        &self,
        queue_url: &str,
        receipt_handle: &str,
        after: Duration,
    ) -> Result<()> {
        let mut seconds = NumBuffer::new();
        let parameters = [
            ("Action", "ChangeMessageVisibility"),
            ("Version", VERSION),
            ("QueueUrl", queue_url),
            ("ReceiptHandle", receipt_handle),
            (
                "VisibilityTimeout",
                after.as_secs().format_into(&mut seconds),
            ),
        ];
        self.call(queue_url, &parameters).map(|_| ())
    }

    fn call(&self, queue_url: &str, parameters: &[(&str, &str)]) -> Result<Response> {
        let endpoint = Endpoint::parse(queue_url)?;
        let request = query::request(endpoint.path(), parameters)
            .header(codec::header::HOST, &endpoint.authority());
        let presenting = self.presenting.clone();
        let signer = http::signed::Signer::new(presenting, &self.access_key, &endpoint, "aws-sqs");
        let request = Signer::new(SERVICE, &self.region, signer).sign(request)?;
        let answer = self
            .connections
            .exchange(&endpoint, self.timeout, Offer::Http11, &request)?;
        query::judge("SQS", answer)
    }
}

/// The action a request asks for, as the far end reads it.
#[must_use]
pub fn action(request: &Request) -> Option<String> {
    parameter(&query::parameters(request), "Action").map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Event, Session};
    use std::assert_matches;
    use std::sync::Arc;
    use transport::secured::Kept;
    use transport::socket;
    use xcore::SecretKind;

    /// Both ends sign and admit by the capability's stand-in (ADR-0068).
    #[test]
    fn the_three_calls_reach_a_session_and_come_back_shaped_as_sqs_shapes_them() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let (kept, secret) = (Arc::new(Kept::default()), Kept::drawn());
        kept.set("partner-x.sqs", SecretKind::Password, &secret);
        let gate = http::fixture::admitting(aws::signing::OWN[0], "AKID", &secret);
        let session =
            Session::new("eu-north-1", Some(gate)).timing_out_after(Some(Duration::from_secs(2)));
        let far_end = http::fixture::serving(session, listener, 5, Session::serve_one);
        let presenting = kept.presenting_in("partner-x.sqs", aws::signing::OWN);
        let client = Client::new("eu-north-1", "AKID", Some(presenting))
            .timing_out_after(Some(Duration::from_secs(2)));
        let queue = format!("http://{address}/123456789012/orders");
        let id = client.send_message(&queue, b"UNA:+.? '").expect("sent");
        assert!(!id.is_empty(), "an id came back");
        client
            .send_message(&queue, "r\u{e4}k <&> \"b\"".as_bytes())
            .expect("sent");
        let messages = client
            .receive_message(&queue, 20, usize::MAX)
            .expect("received");
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].id, id);
        assert_eq!(messages[0].body, b"UNA:+.? '");
        assert_eq!(messages[1].body, "r\u{e4}k <&> \"b\"".as_bytes());
        client
            .delete_message(&queue, &messages[0].receipt_handle)
            .expect("deleted");
        let missing = client
            .delete_message(&queue, "no such handle")
            .expect_err("gone");
        assert!(
            missing.message.contains("404 ReceiptHandleIsInvalid"),
            "{missing}"
        );
        assert!(!missing.retryable);
        let (session, events) = far_end.join().expect("thread");
        assert_eq!(session.messages().len(), 1, "one left in flight");
        assert_matches!(
            &events[2],
            Event::Received {
                count: 2,
                wait: 20,
                ..
            }
        );
        assert_eq!(events[3], Event::Deleted(format!("{queue}#{id}")));
        assert_eq!(
            events[4],
            Event::Refused("ReceiptHandleIsInvalid".to_string())
        );
    }

    #[test]
    fn what_is_not_a_message_body_or_a_queue_url_is_refused_before_a_wire_is_touched() {
        let client = Client::new("r", "a", None);
        let refused = client
            .send_message("http://127.0.0.1:1/q", b"\x00")
            .expect_err("not text");
        assert!(!refused.retryable);
        assert!(refused.message.contains("U+0000"));
        let refused = client
            .send_message("http://127.0.0.1:1/q", &[b'a', 0xff, 0xfe])
            .expect_err("not UTF-8");
        assert!(!refused.retryable);
        assert!(
            refused
                .message
                .starts_with("SQS carries a message body as text: "),
            "{refused}"
        );
        assert!(refused.message.contains("UTF-8"), "{refused}");
        let refused = client
            .send_message("sqs.local/q", b"x")
            .expect_err("no scheme");
        assert!(!refused.retryable);
        assert!(
            client
                .receive_message("http://127.0.0.1:1/q", 0, usize::MAX)
                .expect_err("nobody")
                .retryable
        );
    }
}
