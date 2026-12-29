//! The far end: enough of SQS to answer one Location, and what a test or
//! the System Tests put on loopback.
//!
//! Not SQS. One session holds the messages of every queue it is asked
//! about in memory, admits every request through the admission it is
//! handed — the mechanisms' inward sides behind the gates, never a
//! signature checked here (`aws::signing::admitted`; ADR-0068) — or takes
//! every one where it is handed none, and answers the four calls with the
//! shapes SQS answers them — the message
//! id, the messages with their receipt handles, the error with its code. A
//! `ReceiveMessage` that finds nothing answers at once and records the wait
//! it was asked for rather than holding the connection; a received message
//! stays in flight until it is deleted, as SQS keeps it, or until a
//! `ChangeMessageVisibility` to zero makes it visible again; to a later
//! time, it stays in flight and the time is told. There is no
//! `MD5OfBody`: a Location does not read it, and the estate carries no MD5.

use std::collections::BTreeMap;
use std::fmt;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use codec::xml::escape;
use transport::Taken;
use transport::admit::Admit;
use transport::error::Result;
use transport::in_memory::Queues;

use crate::client::{SERVICE, VERSION};
use aws::query::{self, parameter};
use http::server;
use net::http::{Request, Response};

/// The one sender this in-process queue knows, as SQS names a sender in
/// its `SenderId` system attribute: the loopback's.
pub const LOOPBACK_SENDER: &str = "AIDAXMIPLOOPBACK";

/// What the client did, as [`Session::serve_one`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The client sent a message; here is the Stream, its origin the queue
    /// URL and the id it was given.
    Sent(Taken),
    /// The client received `count` messages from `queue`, asking to wait
    /// `wait` seconds where there were none.
    Received {
        queue: String,
        count: usize,
        wait: u8,
    },
    /// The client deleted this message.
    Deleted(String),
    /// The client made this message visible again at once.
    Released(String),
    /// The client asked that this message be visible again only after so
    /// many seconds.
    Deferred(String, u32),
    /// The client was answered with this error code.
    Refused(String),
}

/// The far end: one region's queues, their messages held in memory.
pub struct Session {
    region: String,
    /// What admits each request, where the session is handed it.
    admit: Option<Arc<dyn Admit>>,
    /// Each message as SQS holds it: text, which is what it answers a
    /// receive with.
    queues: Queues<String>,
    /// How often each message, by its origin, was received.
    received: BTreeMap<String, u32>,
    timeout: Option<Duration>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("region", &self.region)
            .field("admitting", &self.admit.is_some())
            .field("messages", &self.queues.all().count())
            .field("received", &self.received.len())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Session {
    /// Answer requests signed for SQS in `region` that `admit` admits;
    /// every request, where it is handed none.
    #[must_use]
    pub fn new(region: &str, admit: Option<Arc<dyn Admit>>) -> Self {
        Self {
            region: region.to_string(),
            admit,
            queues: Queues::default(),
            received: BTreeMap::new(),
            timeout: None,
        }
    }

    /// Give up on a client that stops mid-request after `timeout`; wait as
    /// long as the connection does where it is `None`.
    #[must_use]
    pub const fn timing_out_after(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    /// Every message held now, keyed `queue_url#id`, in flight or not: the
    /// bytes of its text, as a Stream carries them.
    #[must_use]
    pub fn messages(&self) -> BTreeMap<String, Vec<u8>> {
        self.queues
            .all()
            .map(|(queue, id, body)| (origin(queue, id), body.as_bytes().to_vec()))
            .collect()
    }

    /// Accept one connection on `listener`, answer its one request, and say
    /// what it was.
    ///
    /// # Errors
    /// Where the connection could not be accepted, broke, or sent nothing.
    pub fn serve_one(&mut self, listener: &TcpListener) -> Result<Event> {
        server::serve_one_at_far_end(listener, self.timeout, |request| self.answer(request))
    }

    fn answer(&mut self, request: &Request) -> (Event, Response) {
        let admit = self.admit.as_deref();
        if let Some(failure) = aws::signing::not_admitted(admit, SERVICE, &self.region, request) {
            return refused(403, "SignatureDoesNotMatch", &failure.message);
        }
        let parameters = query::parameters(request);
        if parameter(&parameters, "Version") != Some(VERSION) {
            return refused(
                400,
                "InvalidParameterValue",
                "a version this session does not speak",
            );
        }
        let Some(queue) = parameter(&parameters, "QueueUrl").map(str::to_string) else {
            return refused(400, "MissingParameter", "a request naming no QueueUrl");
        };
        match parameter(&parameters, "Action") {
            Some("SendMessage") => self.send(&queue, &parameters),
            Some("ReceiveMessage") => self.receive(&queue, &parameters),
            Some("DeleteMessage") => self.delete(&queue, &parameters),
            Some("ChangeMessageVisibility") => self.release(&queue, &parameters),
            _ => refused(400, "InvalidAction", "not one of the four calls"),
        }
    }

    fn send(&mut self, queue: &str, parameters: &[(String, String)]) -> (Event, Response) {
        let Some(body) = parameter(parameters, "MessageBody") else {
            return refused(400, "MissingParameter", "a request with no MessageBody");
        };
        if let Some(why) = query::refusal(body.as_bytes()) {
            return refused(400, "InvalidMessageContents", &why);
        }
        let id = self
            .queues
            .push(queue, body.to_string(), |sent| format!("{sent:08x}-xmip"));
        let response = answer(format_args!(
            "<SendMessageResponse><SendMessageResult><MessageId>{id}</MessageId>\
             </SendMessageResult></SendMessageResponse>"
        ));
        (
            Event::Sent(Taken::new(origin(queue, &id), body.as_bytes())),
            response,
        )
    }

    fn receive(&mut self, queue: &str, parameters: &[(String, String)]) -> (Event, Response) {
        let wait = parameter(parameters, "WaitTimeSeconds")
            .and_then(|w| w.parse().ok())
            .unwrap_or(0);
        let most = parameter(parameters, "MaxNumberOfMessages")
            .and_then(|n| n.parse().ok())
            .unwrap_or(1);
        // The sender SQS records and how often it handed the message out,
        // said where the receive asks for them: this in-process queue knows
        // one sender, the loopback's.
        let asked = parameter(parameters, "AttributeName.1") == Some("SenderId");
        let taken = self.queues.receive(queue, most);
        let count = taken.len();
        let mut messages = String::new();
        for (id, body) in taken {
            messages.push_str("<Message><MessageId>");
            messages.push_str(id);
            messages.push_str("</MessageId><ReceiptHandle>rh-");
            messages.push_str(id);
            messages.push_str("</ReceiptHandle><Body>");
            messages.push_str(&escape(body));
            messages.push_str("</Body>");
            if asked {
                let times = self.received.entry(origin(queue, id)).or_default();
                *times = times.saturating_add(1);
                messages.extend([
                    "<Attribute><Name>SenderId</Name><Value>",
                    LOOPBACK_SENDER,
                    "</Value></Attribute><Attribute><Name>ApproximateReceiveCount</Name><Value>",
                    &times.to_string(),
                    "</Value></Attribute>",
                ]);
            }
            messages.push_str("</Message>");
        }
        let response = answer(format_args!(
            "<ReceiveMessageResponse><ReceiveMessageResult>{messages}\
             </ReceiveMessageResult></ReceiveMessageResponse>"
        ));
        (
            Event::Received {
                queue: queue.to_string(),
                count,
                wait,
            },
            response,
        )
    }

    fn delete(&mut self, queue: &str, parameters: &[(String, String)]) -> (Event, Response) {
        let Some(id) = handled(parameters) else {
            return invalid_handle();
        };
        if !self.queues.delete(queue, id) {
            return invalid_handle();
        }
        let xml = "<DeleteMessageResponse><ResponseMetadata><RequestId>xmip\
                   </RequestId></ResponseMetadata></DeleteMessageResponse>";
        (Event::Deleted(origin(queue, id)), answer(xml))
    }

    /// `ChangeMessageVisibility`: to zero, which is what a Location asks for
    /// when a receive cycle failed the message, it is visible again; to a
    /// later time, at most the 12 hours SQS allows, which is what it asks
    /// for when the cycle refused it, it stays in flight here.
    fn release(&mut self, queue: &str, parameters: &[(String, String)]) -> (Event, Response) {
        let after = parameter(parameters, "VisibilityTimeout")
            .and_then(|seconds| seconds.parse::<u32>().ok())
            .filter(|seconds| *seconds <= 43_200);
        let Some(after) = after else {
            return refused(400, "InvalidParameterValue", "no visibility SQS allows");
        };
        let Some(id) = handled(parameters) else {
            return invalid_handle();
        };
        let at = origin(queue, id);
        let event = if after == 0 {
            if !self.queues.release(queue, id) {
                return invalid_handle();
            }
            Event::Released(at)
        } else {
            Event::Deferred(at, after)
        };
        let xml = "<ChangeMessageVisibilityResponse><ResponseMetadata><RequestId>xmip\
                   </RequestId></ResponseMetadata></ChangeMessageVisibilityResponse>";
        (event, answer(xml))
    }
}

/// The id of the message the request's receipt handle names; whether it is
/// in flight is the queue's to say.
fn handled(parameters: &[(String, String)]) -> Option<&str> {
    parameter(parameters, "ReceiptHandle")?.strip_prefix("rh-")
}

fn invalid_handle() -> (Event, Response) {
    refused(
        404,
        "ReceiptHandleIsInvalid",
        "The receipt handle is not valid.",
    )
}

/// The message `id` in `queue`, as an origin says it.
#[must_use]
pub fn origin(queue: &str, id: &str) -> String {
    format!("{queue}#{id}")
}

/// `xml` behind its declaration, written once into the answer's body.
fn answer(xml: impl fmt::Display) -> Response {
    Response {
        body: format!("<?xml version=\"1.0\"?>{xml}").into_bytes(),
        ..Response::new(200).header(codec::header::CONTENT_TYPE, codec::mime::TEXT_XML)
    }
}

fn refused(status: u16, code: &str, message: &str) -> (Event, Response) {
    (
        Event::Refused(code.to_string()),
        query::error(status, code, message),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws::fixture::signed_by;
    use std::assert_matches;

    const QUEUE: &str = "http://sqs.local/123456789012/orders";

    fn signed(parameters: &[(&str, &str)]) -> Request {
        let mut all = vec![("Version", VERSION), ("QueueUrl", QUEUE)];
        all.extend_from_slice(parameters);
        signed_by(
            query::request("/123456789012/orders", &all),
            SERVICE,
            "secret",
        )
    }

    #[test]
    fn a_session_handed_no_admission_takes_every_request() {
        let mut open = Session::new("r", None);
        let all = [
            ("Version", VERSION),
            ("QueueUrl", QUEUE),
            ("Action", "SendMessage"),
            ("MessageBody", "a"),
        ];
        let (_, response) = open.answer(&query::request("/123456789012/orders", &all));
        assert_eq!(response.status, 200);
    }

    #[test]
    fn a_session_answers_in_sqss_shapes_and_refuses_a_bad_signature() {
        let gate = http::fixture::admitting(aws::signing::OWN[0], "AKID", "secret");
        let mut session = Session::new("r", Some(gate));
        let sent = signed(&[("Action", "SendMessage"), ("MessageBody", "a<b")]);
        let (event, response) = session.answer(&sent);
        assert_eq!(response.status, 200);
        assert!(
            response
                .text()
                .expect("text")
                .contains("<MessageId>00000001-xmip</MessageId>")
        );
        let origin = format!("{QUEUE}#00000001-xmip");
        assert_eq!(
            event,
            Event::Sent(Taken::new(origin.clone(), b"a<b".to_vec()))
        );
        let received = signed(&[("Action", "ReceiveMessage"), ("WaitTimeSeconds", "5")]);
        let (event, response) = session.answer(&received);
        assert!(
            response
                .text()
                .expect("text")
                .contains("<Body>a&lt;b</Body>")
        );
        assert_matches!(
            event,
            Event::Received {
                count: 1,
                wait: 5,
                ..
            }
        );
        let (event, response) = session.answer(&received);
        assert!(
            !response.text().expect("text").contains("<Message>"),
            "in flight, not offered again"
        );
        assert_matches!(event, Event::Received { count: 0, .. });
        let deleted = signed(&[
            ("Action", "DeleteMessage"),
            ("ReceiptHandle", "rh-00000001-xmip"),
        ]);
        let (event, response) = session.answer(&deleted);
        assert_eq!((event, response.status), (Event::Deleted(origin), 200));
        assert!(session.messages().is_empty());
        let (event, response) = session.answer(&deleted);
        assert_eq!(event, Event::Refused("ReceiptHandleIsInvalid".to_string()));
        assert_eq!(response.status, 404);
        let empty = signed(&[("Action", "SendMessage"), ("MessageBody", "")]);
        let (event, _) = session.answer(&empty);
        assert_eq!(event, Event::Refused("InvalidMessageContents".to_string()));
        let (_, response) = session.answer(&signed(&[("Action", "PurgeQueue")]));
        assert_eq!(response.status, 400);
        let other = signed_by(query::request("/q", &[]), SERVICE, "wrong");
        let (event, response) = session.answer(&other);
        assert_eq!(event, Event::Refused("SignatureDoesNotMatch".to_string()));
        assert_eq!(response.status, 403);
    }
}
