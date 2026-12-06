# xmip-core-transport-aws-sqs

Amazon SQS (Simple Queue Service) transport, over the Query API signed by Signature Version 4: one message is one Stream, its id kept beside it. A Receive Location receives with long polling and hands each body on, leaving it in flight until the runtime's verdict; a Send Location sends a Stream as one message. A queue URL is a Location. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

What AWS (Amazon Web Services) speaks over HTTP, the Query API and what Signature Version 4 asks of a request among it, comes from [xmip-core-transport-aws](https://github.com/xmip-io/xmip-core-transport-aws) (ADR-0044, amendment 2026-09-24); the endpoint and HTTP itself from [xmip-core-transport-http](https://github.com/xmip-io/xmip-core-transport-http).

## Sending and receiving

A Location's address is its queue URL, `https://sqs.<region>.amazonaws.com/<account>/<queue>`; a send target is another queue URL, or empty for the Location's own. Requests go on connections kept between them (`http::endpoint::Connections`, offering HTTP/1.1). A send carries no deduplication key, so a send is at least once.

A Stream is bytes and SQS carries a message body as text, one to 256 KiB of the characters XML permits, UTF-8 (ADR-0038, amendment 2026-09-26): the transport takes and hands up bytes, and turns them into text only on the wire. A payload that is not that text, or is over the ceiling (`ceiling`), is refused at send with the reason, never replaced (`aws::query::refusal`).

A receive takes up to ten messages, waiting up to `wait_seconds` on an empty queue, or answering at once where none is set. Each arrival carries the `SenderId` SQS wrote, under `context::property::SQS_SENDER_ID`, and the queue's host as its broker; over `https://`, signed with the Location's secret, the broker is marked verified by the TLS handshake (ADR-0019, amendment 2026-10-31). The origin URI is the queue URL, its fragment the message id. A queue is not claimed: a received message is in flight until it is deleted, which is the queue's own claim.

## Acknowledgement

A receive deletes nothing: every message it hands on stays in flight, whole, with its receipt handle kept beside it, until the runtime gives its verdict after the whole receive cycle (runtime-model section 5).

- **Accepted** deletes the message (`DeleteMessage`).
- **Refused** deletes it too. SQS has no call that rejects or dead-letters one message (a queue's redrive policy dead-letters a message only after it was received `maxReceiveCount` times), so a refused message is deleted and not received again; the runtime has audited the refusal, and from Message creation on the Stream is kept in Xmip (ADR-0013).
- **Failed** makes it visible again at once (`ChangeMessageVisibility` to zero seconds), so the next receive gets it rather than waiting out the queue's visibility timeout.

A crash before the verdict leaves the message to that timeout: at least once, never a loss. The release is one more request on a kept connection, made only for a failed cycle.

## Security

- **The wire.** A queue URL of `https://` is reached over Xmip's TLS (Transport Layer Security), [xmip-core-library-tls](https://github.com/xmip-io/xmip-core-library-tls), for receives, deletes and sends, by the http technology's `tls` feature. An `http://` queue, a stand-in's, is in the clear.
- **What it presents.** Receives, deletes, releases and sends are each signed by Signature Version 4 in `Authorization` (`Configured::FRAMES`, `aws::signing::FRAMES`), under the `sqs` scope (`client::SERVICE`) and the Location's `region`, for the queue URL the request goes to; [xmip-core-authenticate-aws-sigv4](https://github.com/xmip-io/xmip-core-authenticate-aws-sigv4) makes the signature. Whose secret signs, and when, is [the AWS crate's](https://github.com/xmip-io/xmip-core-transport-aws#signing) to say.
- **The far end** (`Session`, `SqsTransport::admitting`) answers a request its admission refuses `403 SignatureDoesNotMatch`, and with no admission handed it takes every request, as an open queue does.
- **Not spoken yet.** Nothing the service's protocol defines (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme, `aws-sqs`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The AWS crate's `declaration` feature supplies `access_key_id`.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `region` | both | required | the AWS region requests are signed for |
| `access_key_id` | both | optional | the access key ID requests are signed as |
| `wait_seconds` | receive | optional | seconds an empty queue is long-polled, 0 to 20 |
| `timeout` | both | optional | how long an endpoint that stops answering is waited on |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
