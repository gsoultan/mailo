//! Messages that own their contents, for queues and recorders.

use crate::{Attachment, Email, Envelope, Outgoing, recycle};

/// [`Attachment`] with its own storage.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnedAttachment {
    /// File name shown to the recipient.
    pub filename: String,
    /// MIME type; empty means `application/octet-stream`.
    pub content_type: String,
    /// The file's bytes.
    pub data: Vec<u8>,
    /// Set to embed the file in the HTML body.
    pub content_id: String,
}

/// [`Outgoing`] with its own storage: what [`Queue`](crate::Queue) holds
/// while a message waits. The fields are those of [`Email`], plus `bcc`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnedMessage {
    /// `Name <addr>` or `addr`.
    pub from: String,
    /// `To:` recipients.
    pub to: Vec<String>,
    /// `Cc:` recipients.
    pub cc: Vec<String>,
    /// Blind-copy recipients.
    pub bcc: Vec<String>,
    /// Optional `Reply-To:`.
    pub reply_to: String,
    /// Subject.
    pub subject: String,
    /// `text/plain` body.
    pub text: Vec<u8>,
    /// `text/html` body.
    pub html: Vec<u8>,
    /// Extra header fields.
    pub headers: Vec<(String, String)>,
    /// Attachments and inline parts.
    pub attachments: Vec<OwnedAttachment>,
    /// Unix time for the `Date:` header; `None` means when it is sent.
    pub date: Option<i64>,
    /// The return path, if not `from`; see [`Envelope::from`].
    pub envelope_from: Option<String>,
    /// Who gets the message, if not To, Cc and Bcc; see [`Envelope::to`].
    pub envelope_to: Vec<String>,
}

fn own(l: &[&str]) -> Vec<String> {
    l.iter().map(|&s| s.to_owned()).collect()
}

impl From<&Outgoing<'_>> for OwnedMessage {
    fn from(m: &Outgoing<'_>) -> Self {
        let e = &m.email;
        OwnedMessage {
            from: e.from.to_owned(),
            to: own(e.to),
            cc: own(e.cc),
            bcc: own(m.bcc),
            reply_to: e.reply_to.to_owned(),
            subject: e.subject.to_owned(),
            text: e.text.to_vec(),
            html: e.html.to_vec(),
            headers: e.headers.iter().map(|&(k, v)| (k.to_owned(), v.to_owned())).collect(),
            attachments: e
                .attachments
                .iter()
                .map(|a| OwnedAttachment {
                    filename: a.filename.to_owned(),
                    content_type: a.content_type.to_owned(),
                    data: a.data.to_vec(),
                    content_id: a.content_id.to_owned(),
                })
                .collect(),
            date: e.date,
            envelope_from: m.envelope.from.map(str::to_owned),
            envelope_to: own(m.envelope.to),
        }
    }
}

impl From<&Email<'_>> for OwnedMessage {
    fn from(e: &Email<'_>) -> Self {
        OwnedMessage::from(&Outgoing::from(*e))
    }
}

impl OwnedMessage {
    /// Borrow the message in the form a [`Sender`](crate::Sender) takes:
    /// `sender.send(&message.view().outgoing())`.
    pub fn view(&self) -> View<'_> {
        self.view_in(View::default())
    }

    /// [`view`](Self::view), in the storage of an earlier one.
    pub(crate) fn view_in<'a>(&'a self, spare: View<'static>) -> View<'a> {
        let mut v: View<'a> = spare;
        v.to.extend(self.to.iter().map(String::as_str));
        v.cc.extend(self.cc.iter().map(String::as_str));
        v.bcc.extend(self.bcc.iter().map(String::as_str));
        v.envelope_to.extend(self.envelope_to.iter().map(String::as_str));
        v.envelope_from = self.envelope_from.as_deref();
        v.headers.extend(self.headers.iter().map(|(k, x)| (k.as_str(), x.as_str())));
        v.attachments.extend(self.attachments.iter().map(|a| Attachment {
            filename: &a.filename,
            content_type: &a.content_type,
            data: &a.data,
            content_id: &a.content_id,
        }));
        v.email = Email {
            from: &self.from,
            reply_to: &self.reply_to,
            subject: &self.subject,
            text: &self.text,
            html: &self.html,
            date: self.date,
            ..Email::default()
        };
        v
    }
}

/// An [`OwnedMessage`] borrowed; see [`OwnedMessage::view`].
#[derive(Debug, Clone, Default)]
pub struct View<'a> {
    to: Vec<&'a str>,
    cc: Vec<&'a str>,
    bcc: Vec<&'a str>,
    envelope_from: Option<&'a str>,
    envelope_to: Vec<&'a str>,
    headers: Vec<(&'a str, &'a str)>,
    attachments: Vec<Attachment<'a>>,
    /// The fields that are not lists.
    email: Email<'a>,
}

impl View<'_> {
    /// The message.
    pub fn outgoing(&self) -> Outgoing<'_> {
        Outgoing {
            email: Email {
                to: &self.to,
                cc: &self.cc,
                headers: &self.headers,
                attachments: &self.attachments,
                ..self.email
            },
            bcc: &self.bcc,
            envelope: Envelope { from: self.envelope_from, to: &self.envelope_to },
        }
    }

    /// Give the storage back for the next message.
    pub(crate) fn into_spare(self) -> View<'static> {
        View {
            to: recycle(self.to),
            cc: recycle(self.cc),
            bcc: recycle(self.bcc),
            envelope_from: None,
            envelope_to: recycle(self.envelope_to),
            headers: recycle(self.headers),
            attachments: recycle(self.attachments),
            email: Email::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_and_back() {
        let att = [Attachment { filename: "a.png", content_type: "image/png", data: b"x", content_id: "logo" }];
        let out = Outgoing {
            email: Email {
                from: "a@example.com",
                to: &["b@example.com", "c@example.com"],
                cc: &["d@example.com"],
                reply_to: "r@example.com",
                subject: "s",
                text: b"t",
                html: b"<p>h</p>",
                headers: &[("X-A", "1")],
                attachments: &att,
                date: Some(7),
            },
            bcc: &["e@example.com"],
            envelope: Envelope { from: Some(""), to: &["f@example.com"] },
        };
        assert_eq!(out.recipients(), 1);
        assert_eq!(Outgoing { envelope: Envelope::default(), ..out }.recipients(), 4);
        let m = OwnedMessage::from(&out);
        let spare = m.view().into_spare();
        let v = m.view_in(spare);
        assert_eq!(OwnedMessage::from(&v.outgoing()), m);
        assert_eq!(m.attachments[0].content_id, "logo");
        assert_eq!(m.bcc, ["e@example.com"]);
    }
}
