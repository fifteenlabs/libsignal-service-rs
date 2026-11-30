use chrono::Utc;
use libsignal_core::DeviceId;
use libsignal_protocol::{Pni, ProtocolAddress, ServiceId};
use prost::Message;
use std::fmt;
use uuid::Uuid;

pub use crate::{
    proto::{
        attachment_pointer::Flags as AttachmentPointerFlags,
        data_message::Flags as DataMessageFlags, data_message::Reaction,
        sync_message, AttachmentPointer, CallMessage, DataMessage,
        DecryptionErrorMessage, EditMessage, GroupContextV2, NullMessage,
        ReceiptMessage, StoryMessage, SyncMessage, TypingMessage,
    },
    push_service::ServiceError,
    ServiceIdExt,
};

mod data_message;
mod story_message;

#[derive(Clone, Debug)]
pub struct Metadata {
    pub sender: ServiceId,
    pub destination: ServiceId,
    pub sender_device: DeviceId,
    /// Contains the PNI of the sender if verification was succesfull
    pub pni_verified: Option<Pni>,

    pub client_timestamp: chrono::DateTime<Utc>,
    pub server_timestamp: chrono::DateTime<Utc>,
    /// When the server delivered the envelope to this device, from the
    /// websocket frame rather than the envelope. `None` on messages this
    /// device produced itself and on frames without the header.
    pub server_delivered_timestamp: Option<chrono::DateTime<Utc>>,
    /// Whether the sender marked the envelope as timely. The protocol
    /// defaults to urgent, so this is `true` unless the sender opted out,
    /// as Signal clients do for ICE updates and typing indicators.
    pub urgent: bool,
    pub needs_receipt: bool,
    pub unidentified_sender: bool,
    pub was_plaintext: bool,

    /// A unique UUID for this specific message, produced by the Signal servers.
    ///
    /// The server GUID is used to report spam messages.
    pub server_guid: Option<Uuid>,

    /// Opaque token from the incoming envelope, replayed to the server when
    /// reporting this message as spam. `None` when the envelope carried none.
    pub report_spam_token: Option<Vec<u8>>,
}

impl fmt::Display for Metadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Metadata {{ sender: {}, guid: {}, server timestamp: {} }}",
            self.sender.service_id_string(),
            // XXX: should this still be optional?
            self.server_guid
                .map(|u| u.to_string())
                .as_deref()
                .unwrap_or("None"),
            self.server_timestamp,
        )
    }
}

impl Metadata {
    /// How long the server held this envelope before delivering it, the way
    /// Signal Android computes a call message's age: delivered minus
    /// accepted, clamped at zero, zero when the delivery time is unknown.
    /// Never derived from the local clock.
    pub fn server_delivery_age(&self) -> std::time::Duration {
        self.server_delivered_timestamp
            .and_then(|delivered| {
                (delivered - self.server_timestamp).to_std().ok()
            })
            .unwrap_or_default()
    }

    pub(crate) fn protocol_address(
        &self,
    ) -> Result<ProtocolAddress, libsignal_core::InvalidDeviceId> {
        self.sender.to_protocol_address(self.sender_device)
    }
}

#[derive(Clone, Debug)]
pub struct Content {
    pub metadata: Metadata,
    pub body: ContentBody,
}

impl Content {
    pub fn from_body(body: impl Into<ContentBody>, metadata: Metadata) -> Self {
        Self {
            metadata,
            body: body.into(),
        }
    }

    /// Converts a proto::Content into a public Content, including metadata.
    pub fn from_proto(
        p: crate::proto::Content,
        metadata: Metadata,
    ) -> Result<Self, ServiceError> {
        let Some(content) = p.content else {
            return Err(ServiceError::UnsupportedContent);
        };

        use crate::proto::content::Content;
        match content {
            Content::DataMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::SyncMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::CallMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::NullMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::ReceiptMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::TypingMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::DecryptionErrorMessage(msg) => Ok(Self {
                metadata,
                body: ContentBody::DecryptionErrorMessage(
                    DecryptionErrorMessage::decode(msg.as_ref())?,
                ),
            }),
            Content::StoryMessage(msg) => Ok(Self::from_body(msg, metadata)),
            Content::EditMessage(msg) => Ok(Self::from_body(msg, metadata)),
        }
    }
}

impl fmt::Display for ContentBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NullMessage(_) => write!(f, "NullMessage"),
            Self::DataMessage(m) => {
                match (&m.body, &m.reaction, m.attachments.len()) {
                    (Some(body), _, 0) => {
                        write!(f, "DataMessage({})", body)
                    },
                    (Some(body), _, n) => {
                        write!(f, "DataMessage({}, attachments: {n})", body)
                    },
                    (None, Some(emoji), _) => {
                        write!(
                            f,
                            "DataMessage(reaction: {})",
                            emoji.emoji.as_deref().unwrap_or("None")
                        )
                    },
                    (None, _, n) if n > 0 => {
                        write!(f, "DataMessage(attachments: {n})")
                    },
                    _ => {
                        write!(f, "{self:?}")
                    },
                }
            },
            Self::SynchronizeMessage(_) => write!(f, "SynchronizeMessage"),
            Self::CallMessage(_) => write!(f, "CallMessage"),
            Self::ReceiptMessage(_) => write!(f, "ReceiptMessage"),
            Self::TypingMessage(_) => write!(f, "TypingMessage"),
            // Self::SenderKeyDistributionMessage(_) => write!(f, "SenderKeyDistributionMessage"),
            Self::DecryptionErrorMessage(_) => {
                write!(f, "DecryptionErrorMessage")
            },
            Self::StoryMessage(_) => write!(f, "StoryMessage"),
            Self::EditMessage(_) => write!(f, "EditMessage"),
        }
    }
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ContentBody {
    NullMessage(NullMessage),
    DataMessage(DataMessage),
    SynchronizeMessage(SyncMessage),
    CallMessage(CallMessage),
    ReceiptMessage(ReceiptMessage),
    TypingMessage(TypingMessage),
    // SenderKeyDistributionMessage(SenderKeyDistributionMessage),
    DecryptionErrorMessage(DecryptionErrorMessage),
    StoryMessage(StoryMessage),
    EditMessage(EditMessage),
}

impl NullMessage {
    pub fn generate<R: rand::Rng + rand::CryptoRng>(rng: &mut R) -> Self {
        // Random length between 1 and 140 bytes
        let padding_length = (rng.next_u64() % 140) as usize + 1;
        let mut padding = vec![0; padding_length];
        rng.fill(padding.as_mut_slice());
        NullMessage {
            padding: Some(padding),
        }
    }
}

impl ContentBody {
    /// Whether this content goes out with the envelope's `urgent` flag, as
    /// Signal-Android and Desktop send it. The server pushes an urgent message
    /// to wake the recipient's phone; anything else waits until the device next
    /// connects.
    ///
    /// Messages people read (data and edit messages) are urgent, and so are the
    /// three syncs another device of ours has to act on promptly: read syncs,
    /// so a notification read here is cleared there, and requests for contacts
    /// and for keys. Receipts, typing, retry requests, stories, sent
    /// transcripts and every other sync are not. Call messages default to
    /// urgent, but their urgency varies per message (ICE updates are not), so
    /// callers sending calls pass the flag themselves.
    pub fn is_urgent(&self) -> bool {
        use crate::proto::sync_message::{request::Type, Content};

        match self {
            Self::DataMessage(_)
            | Self::EditMessage(_)
            | Self::CallMessage(_) => true,
            Self::SynchronizeMessage(sync) => {
                !sync.read.is_empty()
                    || matches!(
                        &sync.content,
                        Some(Content::Request(request))
                            if matches!(request.r#type(), Type::Contacts | Type::Keys)
                    )
            },
            Self::NullMessage(_)
            | Self::ReceiptMessage(_)
            | Self::TypingMessage(_)
            | Self::DecryptionErrorMessage(_)
            | Self::StoryMessage(_) => false,
        }
    }

    pub fn into_proto(self) -> crate::proto::Content {
        use crate::proto::content::Content;

        let inner = match self {
            Self::NullMessage(msg) => Content::NullMessage(msg),
            Self::DataMessage(msg) => Content::DataMessage(msg),
            Self::SynchronizeMessage(msg) => Content::SyncMessage(msg),
            Self::CallMessage(msg) => Content::CallMessage(msg),
            Self::ReceiptMessage(msg) => Content::ReceiptMessage(msg),
            Self::TypingMessage(msg) => Content::TypingMessage(msg),
            Self::DecryptionErrorMessage(msg) => {
                Content::DecryptionErrorMessage(msg.encode_to_vec())
            },
            Self::StoryMessage(msg) => Content::StoryMessage(msg),
            Self::EditMessage(msg) => Content::EditMessage(msg),
        };
        crate::proto::Content {
            content: Some(inner),
            // TODO: handle SKDM; ideally this is also "tacked on" when needed,
            // and not handled as a separate message.
            sender_key_distribution_message: None,
            // PNI signature gets added down the message sender stream
            pni_signature_message: None,
        }
    }
}

macro_rules! impl_from_for_content_body {
    ($enum:ident ($t:ty)) => {
        impl From<$t> for ContentBody {
            fn from(inner: $t) -> ContentBody {
                ContentBody::$enum(inner)
            }
        }
    };
}

impl_from_for_content_body!(NullMessage(NullMessage));
impl_from_for_content_body!(DataMessage(DataMessage));
impl_from_for_content_body!(SynchronizeMessage(SyncMessage));
impl_from_for_content_body!(CallMessage(CallMessage));
impl_from_for_content_body!(ReceiptMessage(ReceiptMessage));
impl_from_for_content_body!(TypingMessage(TypingMessage));
// impl_from_for_content_body!(SenderKeyDistributionMessage(
//     SenderKeyDistributionMessage
// ));
// impl_from_for_content_body!(DecryptionErrorMessage(DecryptionErrorMessage));
impl_from_for_content_body!(StoryMessage(StoryMessage));
impl_from_for_content_body!(EditMessage(EditMessage));

macro_rules! impl_from_for_sync_message {
    ($t:ident) => {
        impl From<$crate::proto::sync_message::$t> for SyncMessage {
            fn from(inner: sync_message::$t) -> SyncMessage {
                SyncMessage {
                    content: Some($crate::proto::sync_message::Content::$t(
                        inner,
                    )),
                    ..SyncMessage::with_padding(&mut rand::rng())
                }
            }
        }
    };
}

impl_from_for_sync_message!(Sent);
impl_from_for_sync_message!(Contacts);
impl_from_for_sync_message!(Request);
impl_from_for_sync_message!(Blocked);
// impl_from_for_sync_message!(Verified); // maps on crate::proto::Verified instead?
impl_from_for_sync_message!(Configuration);
impl_from_for_sync_message!(ViewOnceOpen);
impl_from_for_sync_message!(FetchLatest);
impl_from_for_sync_message!(Keys);
impl_from_for_sync_message!(MessageRequestResponse);
impl_from_for_sync_message!(OutgoingPayment);
impl_from_for_sync_message!(PniChangeNumber);
impl_from_for_sync_message!(CallEvent);
impl_from_for_sync_message!(CallLinkUpdate);
impl_from_for_sync_message!(CallLogEvent);
impl_from_for_sync_message!(DeleteForMe);
impl_from_for_sync_message!(DeviceNameChange);
impl_from_for_sync_message!(AttachmentBackfillRequest);
impl_from_for_sync_message!(AttachmentBackfillResponse);
impl_from_for_sync_message!(UsernameChange);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push_service::DEFAULT_DEVICE_ID;
    use chrono::TimeDelta;
    use std::time::Duration;

    fn metadata(delivered_after: Option<TimeDelta>) -> Metadata {
        let accepted =
            chrono::DateTime::from_timestamp_millis(1_700_000_000_000).unwrap();
        let aci = ServiceId::Aci(Uuid::nil().into());
        Metadata {
            sender: aci,
            destination: aci,
            sender_device: *DEFAULT_DEVICE_ID,
            pni_verified: None,
            client_timestamp: accepted,
            server_timestamp: accepted,
            server_delivered_timestamp: delivered_after
                .map(|delta| accepted + delta),
            urgent: true,
            needs_receipt: false,
            unidentified_sender: false,
            was_plaintext: false,
            server_guid: None,
            report_spam_token: None,
        }
    }

    #[test]
    fn delivery_age_is_the_time_spent_in_the_queue() {
        let metadata = metadata(Some(TimeDelta::seconds(90)));
        assert_eq!(metadata.server_delivery_age(), Duration::from_secs(90));
    }

    #[test]
    fn delivery_age_is_zero_when_unknown_or_skewed() {
        assert_eq!(metadata(None).server_delivery_age(), Duration::ZERO);
        let skewed = metadata(Some(TimeDelta::seconds(-5)));
        assert_eq!(skewed.server_delivery_age(), Duration::ZERO);
    }

    mod urgency {
        use super::super::*;
        use crate::proto::{
            sync_message::{self, request::Type, Content},
            DecryptionErrorMessage, EditMessage, ReceiptMessage, StoryMessage,
            TypingMessage,
        };

        fn sync(content: Content) -> ContentBody {
            ContentBody::SynchronizeMessage(SyncMessage {
                content: Some(content),
                ..Default::default()
            })
        }

        fn request(r#type: Type) -> ContentBody {
            sync(Content::Request(sync_message::Request {
                r#type: Some(r#type.into()),
            }))
        }

        // Each value is the one Signal-Android (SignalServiceMessageSender)
        // and Desktop (SendMessage.preload.ts) send. Urgent wakes the
        // recipient's phone with a push, so a wrong `true` costs every peer a
        // wake-up.
        #[test]
        fn urgency_matches_the_official_clients() {
            let urgent = [
                ContentBody::DataMessage(DataMessage::default()),
                ContentBody::EditMessage(EditMessage::default()),
                ContentBody::CallMessage(CallMessage::default()),
                ContentBody::SynchronizeMessage(SyncMessage {
                    read: vec![sync_message::Read::default()],
                    ..Default::default()
                }),
                request(Type::Contacts),
                request(Type::Keys),
            ];
            let not_urgent = [
                ContentBody::ReceiptMessage(ReceiptMessage::default()),
                ContentBody::TypingMessage(TypingMessage::default()),
                ContentBody::NullMessage(NullMessage::default()),
                ContentBody::DecryptionErrorMessage(
                    DecryptionErrorMessage::default(),
                ),
                ContentBody::StoryMessage(StoryMessage::default()),
                ContentBody::SynchronizeMessage(SyncMessage {
                    viewed: vec![sync_message::Viewed::default()],
                    ..Default::default()
                }),
                sync(Content::Sent(sync_message::Sent::default())),
                sync(Content::Blocked(sync_message::Blocked::default())),
                sync(Content::ViewOnceOpen(
                    sync_message::ViewOnceOpen::default(),
                )),
                sync(Content::Configuration(
                    sync_message::Configuration::default(),
                )),
                sync(
                    Content::FetchLatest(sync_message::FetchLatest::default()),
                ),
                sync(Content::MessageRequestResponse(
                    sync_message::MessageRequestResponse::default(),
                )),
                sync(Content::CallEvent(sync_message::CallEvent::default())),
                sync(
                    Content::DeleteForMe(sync_message::DeleteForMe::default()),
                ),
                request(Type::Blocked),
                request(Type::Configuration),
                ContentBody::SynchronizeMessage(SyncMessage::default()),
            ];

            for body in urgent {
                assert!(body.is_urgent(), "should be urgent: {body:?}");
            }
            for body in not_urgent {
                assert!(!body.is_urgent(), "should not be urgent: {body:?}");
            }
        }
    }
}
