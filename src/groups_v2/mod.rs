//! Everything needed to support [Signal Groups v2](https://signal.org/blog/new-groups/)
mod invite_link;
mod manager;
mod model;
mod operations;
pub mod utils;

pub use invite_link::GroupInviteLink;
pub use manager::{
    decrypt_group, CredentialsCache, CredentialsCacheError, GroupsManager,
    InMemoryCredentialsCache,
};
pub use model::{
    AccessControl, AccessRequired, BannedMember, Group, GroupChange,
    GroupChanges, GroupJoinInfo, GroupLogEntry, GroupMemberCandidate, Member,
    PendingMember, RequestingMember, Role, Timer,
};
pub use operations::{GroupDecodingError, GroupOperations};

use crate::proto::GroupContextV2;
use zkgroup::{
    groups::{GroupMasterKey, GroupSecretParams},
    ServerPublicParams,
};

/// The newest kind of group change this library reads in full. Signal raises the epoch
/// when it adds a kind of change that older clients can't apply.
pub const SUPPORTED_CHANGE_EPOCH: u32 = 7;

/// Decrypt the `groupChange` field of a `GroupContextV2` using only the
/// master key embedded in the context — no server credentials required.
/// Returns `None` when either field is absent or the bytes are empty.
pub fn decrypt_group_context_changes(
    group_context: &GroupContextV2,
) -> Result<Option<GroupChanges>, GroupDecodingError> {
    Ok(match encrypted_change(group_context)? {
        Some((operations, change)) => {
            Some(operations.decrypt_group_change(change)?)
        },
        None => None,
    })
}

/// [`decrypt_group_context_changes`], for a context another user sent: anything but a
/// change the server signed for this very group is
/// [`GroupDecodingError::BadServerSignature`] or [`GroupDecodingError::WrongGroup`].
pub fn decrypt_signed_group_context_changes(
    server_public_params: &ServerPublicParams,
    group_context: &GroupContextV2,
) -> Result<Option<GroupChanges>, GroupDecodingError> {
    Ok(match encrypted_change(group_context)? {
        Some((operations, change)) => Some(
            operations
                .decrypt_signed_group_change(server_public_params, change)?,
        ),
        None => None,
    })
}

fn encrypted_change(
    group_context: &GroupContextV2,
) -> Result<
    Option<(GroupOperations, crate::proto::GroupChange)>,
    GroupDecodingError,
> {
    let (master_key_bytes, group_change_bytes) = match (
        group_context.master_key.as_ref(),
        group_context.group_change.as_ref(),
    ) {
        (Some(mk), Some(gc)) if !gc.is_empty() => (mk, gc),
        _ => return Ok(None),
    };
    let key: [u8; 32] = master_key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| GroupDecodingError::WrongBlob)?;
    let secret_params =
        GroupSecretParams::derive_from_master_key(GroupMasterKey::new(key));
    let encrypted =
        prost::Message::decode(bytes::Bytes::from(group_change_bytes.clone()))?;
    Ok(Some((GroupOperations::new(secret_params), encrypted)))
}
