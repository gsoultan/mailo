//! Recognising a message that was seen before.

use core::fmt;

use aws_lc_rs::digest::{Context, SHA256};

use crate::Extracted;

/// What tells one received message from another, from
/// [`Extracted::identity`].
///
/// The three kinds must not be mixed up, so store the kind
/// ([`source`](Self::source)) next to the value (the `Display` form). Add
/// your own account or tenant to the key: mailo cannot know which mailboxes
/// belong together.
///
/// A sender picks the Message-ID, and so the identity. Skip duplicates by
/// it, but do not base a security decision on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Identity<'a> {
    /// The Message-ID, the same wherever the message turns up.
    MessageId(&'a str),
    /// The mailbox and the IMAP UID. Valid in that mailbox only, for as
    /// long as its UIDVALIDITY stays the same.
    Uid {
        /// The mailbox.
        mailbox: &'a str,
        /// The UID.
        uid: u32,
    },
    /// The SHA-256 of the content. Two copies of the same content share it.
    Content([u8; 32]),
}

impl Identity<'_> {
    /// `"message-id"`, `"uid"` or `"content"`.
    pub fn source(&self) -> &'static str {
        match self {
            Identity::MessageId(_) => "message-id",
            Identity::Uid { .. } => "uid",
            Identity::Content(_) => "content",
        }
    }
}

impl fmt::Display for Identity<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Identity::MessageId(id) => f.write_str(id),
            Identity::Uid { mailbox, uid } => write!(f, "{mailbox}/{uid}"),
            Identity::Content(d) => d.iter().try_for_each(|b| write!(f, "{b:02x}")),
        }
    }
}

/// Hashes fields with their lengths in front, so that moving bytes from one
/// field to the next changes the digest.
struct Fields(Context);

impl Fields {
    fn field(&mut self, parts: &[&[u8]]) {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        self.0.update(&(len as u64).to_be_bytes());
        for p in parts {
            self.0.update(p);
        }
    }
}

impl Extracted {
    /// What identifies this message: its Message-ID, else the mailbox and
    /// UID it was fetched from (`at`), else a digest of its content. `None`
    /// for a message with nothing in it.
    ///
    /// ```
    /// use mailo_mime::Extracted;
    /// let mut m = Extracted::new();
    /// m.read(b"From: a@example.com\r\nMessage-ID: <1@example.com>\r\n\r\nHi")?;
    /// let id = m.identity(None).unwrap();
    /// assert_eq!((id.source(), id.to_string().as_str()), ("message-id", "1@example.com"));
    /// # Ok::<(), mailo_mime::ParseError>(())
    /// ```
    pub fn identity<'a>(&'a self, at: Option<(&'a str, u32)>) -> Option<Identity<'a>> {
        if !self.message_id().is_empty() {
            return Some(Identity::MessageId(self.message_id()));
        }
        if let Some((mailbox, uid)) = at.filter(|&(_, uid)| uid != 0) {
            return Some(Identity::Uid { mailbox, uid });
        }
        if self.from().is_empty()
            && self.subject().is_empty()
            && self.text().is_empty()
            && self.html().is_empty()
            && self.attachments().next().is_none()
        {
            return None;
        }
        let mut h = Fields(Context::new(&SHA256));
        h.field(&[self.from().as_bytes()]);
        h.field(&[self.subject().as_bytes()]);
        h.field(&[self.date().as_bytes()]);
        for (name, addr) in self.to() {
            if name.is_empty() {
                h.field(&[addr.as_bytes()]);
                continue;
            }
            // `"Name" <addr>`, with `"` and `\` escaped.
            let escapes = name.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
            h.0.update(&((name.len() + escapes + addr.len() + 5) as u64).to_be_bytes());
            h.0.update(b"\"");
            let mut rest = name;
            while let Some(i) = rest.find(['"', '\\']) {
                let (a, b) = rest.split_at(i);
                h.0.update(a.as_bytes());
                h.0.update(b"\\");
                let (c, b) = b.split_at(1);
                h.0.update(c.as_bytes());
                rest = b;
            }
            for p in [rest, "\" <", addr, ">"] {
                h.0.update(p.as_bytes());
            }
        }
        h.field(&[self.text()]);
        h.field(&[self.html()]);
        for a in self.attachments() {
            h.field(&[a.filename.as_bytes()]);
            h.field(&[a.data]);
        }
        let mut out = [0; 32];
        for (o, b) in out.iter_mut().zip(h.0.finish().as_ref()) {
            *o = *b;
        }
        Some(Identity::Content(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(raw: &str) -> Extracted {
        let mut m = Extracted::new();
        assert_eq!(m.read(raw.as_bytes()), Ok(()));
        m
    }

    fn show(m: &Extracted, at: Option<(&str, u32)>) -> String {
        m.identity(at).map_or("none".into(), |i| format!("{} {i}", i.source()))
    }

    #[test]
    fn best_source_first() {
        let m = read("Message-ID: \t< a@b >\r\nFrom: x@y.z\r\n\r\nhi");
        assert_eq!(show(&m, Some(("INBOX", 7))), "message-id a@b");
        let m = read("Message-ID: <>\r\nFrom: x@y.z\r\n\r\nhi");
        assert_eq!(show(&m, Some(("Archive/2024", 7))), "uid Archive/2024/7");
        assert!(show(&m, Some(("INBOX", 0))).starts_with("content "));
        assert_eq!(show(&read("X-Nothing: here\r\n\r\n"), None), "none");
    }

    /// The digests gsmail's `MessageIdentity` gives.
    #[test]
    fn digests_match_gsmail() {
        for (raw, want) in GSMAIL {
            assert_eq!(show(&read(raw), None), format!("content {want}"), "{raw}");
        }
    }

    #[test]
    fn fields_do_not_run_together() {
        let a = read("From: x@y.z\r\nSubject: ab\r\n\r\nc");
        let b = read("From: x@y.z\r\nSubject: a\r\n\r\nbc");
        assert_ne!(show(&a, None), show(&b, None));
    }

    const GSMAIL: [(&str, &str); 3] = [
        (
            "From: Ann <a@example.com>\r\nTo: b@example.com\r\nSubject: Hi\r\nDate: Mon, 1 Jan 2024 00:00:00 +0000\r\n\r\nbody",
            "10ae2e7eef19585b6e6938b8a489f9c082c85a73ad397519d599c2a1b4d72b8c",
        ),
        (
            "From: a@example.com\r\nTo: \"Bob \\\"B\\\\\" <b@example.com>, Carol <c@example.com>\r\nSubject: Hi\r\n\r\n",
            "2ff0b8e05c7ca7a56ce8b1b6ea6add517aaa8c8d67c71236e5fad2ef458ae10d",
        ),
        (
            "From: a@example.com\r\nSubject: s\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\ntext\r\n--x\r\nContent-Type: text/html\r\n\r\n<p>h</p>\r\n--x\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--x--\r\n",
            "65f119057b8b95137ec278cca7b037572b6ded7f6906415698916ff6205b361f",
        ),
    ];
}
