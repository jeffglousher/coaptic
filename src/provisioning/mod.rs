//! Authenticated, bounded EDHOC provisioning with pinned P-256 credentials.
//!
//! The optional `edhoc` feature supports method 3, cipher suites 2 and 3, credentials
//! by reference and mandatory message 4. Install each [`PinnedPeer`] through
//! an authenticated commissioning channel. An untrusted network or a UUID
//! lookup is insufficient to establish trust. Authorization is checked against
//! the authenticated [`Principal`] before a session becomes usable.
//!
//! Persist identity and trust, then run a fresh handshake after either peer
//! restarts. Supply fresh cryptographically secure entropy on every attempt.
//! Session keys are volatile: never restore them into a new App. A new
//! [`Session`] belongs to a fresh App or a newly installed association, without
//! old exchanges, replay state, cached replies or Observe registrations. Reusing a session key instead
//! requires the durable sequence and replay contracts in [`crate::oscore`].
//!
//! Handshake state and keys have redacted Debug output. Retained handshake
//! secrets and derivation scratch are erased on completion, failure and drop.
//! This does not promise erasure of compiler-created copies or registers.
//! All storage is fixed; EAD fields are bounded by [`Ead::CAPACITY`]. Larger
//! profiles and credential discovery are refused. Transport integration owns
//! retries and must retransmit the exact
//! saved message rather than creating a new ephemeral key for a retry.
//!
//! The private EDHOC implementation is Lakers v0.8.0 with a pinned parser/MAC
//! hardening patch. Its BSD notice and source provenance ship with the crate.

mod authority;
mod cloud;
mod coap;
mod connection_id;
mod crypto;
mod ead;
mod enrollment;
mod exporter;
mod identity;
mod lakers;
mod local_pairing;
mod managed;
mod pairing_transport;
mod peer_error;
mod profile;
mod receipt;
mod trust;

pub use authority::{
    ApprovalCommitError, ApprovalError, EnrollmentAnchor, EnrollmentAuthority, EnrollmentRecord,
    EnrollmentRecordParts, EnrollmentStore,
};
pub use cloud::{
    AdmissionLimits, AdmissionRegistry, AdmittedSession, Association, CloudAdmission, CloudError,
};
pub use coap::{
    CoapProvisioner, CoapRecovery, PollError, RecoveryAdmission, RecoveryError, Status,
};
pub use connection_id::ConnectionId;
pub use ead::{Ead, EadError, EadItem};
pub use enrollment::{
    AuthenticatedPolicyRequest, AuthorityConnection, AuthorityResponder, BootstrapAuthority,
    EnrollmentError, EnrollmentPolicy, OnlinePolicyAuthority, PendingPolicy, PolicyQuery,
    PolicyServeError, PolicySnapshot, ProtectedPolicyResponse, VerifiedPolicy,
};
pub use exporter::{Exporter, ExporterError};
pub use identity::{Identity, IdentityProvisionError, PinnedPeer, Principal};
pub use local_pairing::{
    LocalPairing, PairingChallenge, PairingCommitError, PairingError, PairingRecord, PairingUpdate,
};
pub use managed::{
    ManagedAdmission, ManagedAdmissionBlocker, ManagedAsyncError, ManagedCall, ManagedConnection,
    ManagedDeferredReply, ManagedError, ManagedIoError, ManagedRefreshError, ManagedSubscription,
    PolicyValidity,
};
pub use pairing_transport::{
    CommissioningDecoder, CommissioningPending, CommissioningReply, CommissioningRequest,
};
pub use peer_error::{PeerError, PeerErrorCode};
pub use profile::CipherSuite;
pub use receipt::{
    OperationId, Receipt, ReceiptError, ReceiptStore, TelemetryOperation, commit_telemetry,
};
pub use trust::{
    PeerTrust, TrustAnchor, TrustCommitError, TrustError, TrustGrant, TrustRecord, TrustRecordParts,
};

use core::fmt;

use self::lakers::{CredentialTransfer, EDHOCMethod};

use crate::oscore::{DeriveParams, SecurityContext};

use crypto::Crypto;

/// Provisioning failure. A failed transition consumes its handshake state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A private scalar or public P-256 point is invalid.
    InvalidKey,
    /// The entropy source failed.
    Entropy,
    /// The message is malformed or exceeds the fixed capacity.
    Parsing,
    /// The method, suite, CID, credential profile or critical EAD is unsupported.
    Profile,
    /// The peer did not authenticate with the installed credential.
    Authentication,
    /// The authenticated identity is no longer authorized.
    Unauthorized,
    /// The local identity and peer use the same authentication key.
    SelfPeer,
    /// OSCORE derivation failed.
    Derivation,
}

impl From<lakers::EDHOCError> for Error {
    fn from(value: lakers::EDHOCError) -> Self {
        match value {
            lakers::EDHOCError::MacVerificationFailed
            | lakers::EDHOCError::UnexpectedCredential => Self::Authentication,
            _ => Self::Parsing,
        }
    }
}

/// A complete EDHOC message in fixed storage.
#[derive(Clone, Eq, PartialEq)]
pub struct Message {
    bytes: [u8; lakers::MAX_MESSAGE_SIZE_LEN],
    len: usize,
}

impl Message {
    /// Maximum accepted message size, independent of an App's body pools.
    pub const CAPACITY: usize = lakers::MAX_MESSAGE_SIZE_LEN;

    /// Copies exactly one wire message; empty and oversized messages fail.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > Self::CAPACITY {
            return Err(Error::Parsing);
        }
        let mut result = Self {
            bytes: [0; lakers::MAX_MESSAGE_SIZE_LEN],
            len: bytes.len(),
        };
        result.bytes[..bytes.len()].copy_from_slice(bytes);
        Ok(result)
    }

    /// Returns the complete wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn buffer(&self) -> Result<lakers::EdhocMessageBuffer, Error> {
        lakers::EdhocMessageBuffer::new_from_slice(self.as_bytes()).map_err(|_| Error::Parsing)
    }

    fn from_buffer(buffer: &lakers::EdhocMessageBuffer) -> Result<Self, Error> {
        Self::from_slice(buffer.as_slice())
    }
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message").field("len", &self.len).finish()
    }
}

fn check_identity(identity: &Identity, peer: &PinnedPeer) -> Result<(), Error> {
    if identity.public_x() == peer.credential().public_key().ok_or(Error::InvalidKey)? {
        return Err(Error::SelfPeer);
    }
    Ok(())
}

fn check_reference(id: &lakers::IdCred, peer: &PinnedPeer) -> Result<(), Error> {
    let credential = peer.credential();
    let kid = credential.kid.ok_or(Error::Profile)?;
    let kid_bytes = kid.as_slice();
    if kid_bytes.len() != 1 || id.as_full_value() != [0xa1, 4, 0x41, kid_bytes[0]] {
        return Err(Error::Authentication);
    }
    Ok(())
}

fn message_1_peer_id(message: &Message) -> Result<ConnectionId, Error> {
    let (method, suites, _, cid, _) =
        lakers::parse_message_1(&message.buffer()?).map_err(|_| Error::Profile)?;
    if method != 3 || CipherSuite::selected(suites.as_slice()).is_none() {
        return Err(Error::Profile);
    }
    ConnectionId::from_lakers(cid)
}

// Recognize only a fully parsed message 1 in the selected method profile.
// A suite refusal does not need ephemeral entropy or an authenticated peer.
fn wrong_selected_suite_peer_id(message: &Message) -> Option<ConnectionId> {
    let (method, suites, _, cid, _) = lakers::parse_message_1(&message.buffer().ok()?).ok()?;
    if method != 3 || CipherSuite::selected(suites.as_slice()).is_some() {
        return None;
    }
    ConnectionId::from_lakers(cid).ok()
}

struct MessageFailure {
    error: Error,
    code: PeerErrorCode,
}

impl From<Error> for MessageFailure {
    fn from(error: Error) -> Self {
        Self {
            error,
            code: PeerErrorCode::Unspecified,
        }
    }
}

impl From<lakers::EDHOCError> for MessageFailure {
    fn from(error: lakers::EDHOCError) -> Self {
        Error::from(error).into()
    }
}

struct InitiatorFailure {
    failure: MessageFailure,
    peer_id: Option<ConnectionId>,
}

impl From<Error> for InitiatorFailure {
    fn from(error: Error) -> Self {
        Self {
            failure: error.into(),
            peer_id: None,
        }
    }
}

impl From<lakers::EDHOCError> for InitiatorFailure {
    fn from(error: lakers::EDHOCError) -> Self {
        Error::from(error).into()
    }
}

impl MessageFailure {
    fn response_code(&self) -> crate::message::Code {
        if matches!(
            self.error,
            Error::Entropy | Error::SelfPeer | Error::Derivation
        ) {
            crate::message::Code::INTERNAL_SERVER_ERROR
        } else {
            crate::message::Code::BAD_REQUEST
        }
    }

    fn payload(&self) -> &'static [u8] {
        match self.code {
            PeerErrorCode::WrongCipherSuite => &[2, 0x82, 2, 3],
            PeerErrorCode::UnknownCredential => &[3, 0xf5],
            _ => b"\x01\x6cEDHOC failed",
        }
    }
}

/// An unauthenticated credential lookup hint decoded from EDHOC message 3.
///
/// A trusted registry must resolve it to one unambiguous installed credential.
/// Possession and current policy are checked afterward against the full principal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CredentialReference(u8);

impl CredentialReference {
    /// One-byte credential reference supported by this commissioning profile.
    #[must_use]
    pub const fn kid(self) -> u8 {
        self.0
    }

    fn from_id(id: &lakers::IdCred) -> Result<Self, Error> {
        match id.as_full_value() {
            [0xa1, 4, 0x41, kid] => Ok(Self(*kid)),
            _ => Err(Error::Profile),
        }
    }
}

/// Initiator awaiting the responder's authenticated message 2.
pub struct Initiator {
    state: lakers::EdhocInitiatorWaitM2<Crypto>,
    peer: PinnedPeer,
    local_principal: Principal,
    local_id: ConnectionId,
    suite: CipherSuite,
}

impl Initiator {
    /// Starts a new handshake with fresh ephemeral entropy and an installed pin.
    /// The local connection ID is zero and must be reserved outside live sessions.
    pub fn start(
        identity: &Identity,
        peer: PinnedPeer,
        entropy: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(Self, Message), Error> {
        Self::start_with_id(identity, peer, ConnectionId::INITIATOR, entropy)
    }

    /// Starts a fresh handshake with a caller-reserved local connection identifier.
    /// Reserve this ID outside all live EDHOC sessions and OSCORE recipient IDs
    /// without an ID Context. The peer chooses and authenticates its own distinct ID.
    pub fn start_with_id(
        identity: &Identity,
        peer: PinnedPeer,
        local_id: ConnectionId,
        entropy: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(Self, Message), Error> {
        Self::start_with_suite(identity, peer, local_id, CipherSuite::Suite2, entropy)
    }

    /// Start with a locally selected suite; peer errors never change this choice.
    /// Reserve `local_id` outside all live handshakes and OSCORE recipient IDs.
    pub fn start_with_suite(
        identity: &Identity,
        peer: PinnedPeer,
        local_id: ConnectionId,
        suite: CipherSuite,
        entropy: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(Self, Message), Error> {
        Self::start_with_suite_and_ead(identity, peer, local_id, suite, &Ead::new(), entropy)
    }

    /// Start with a locally selected suite and an exact outgoing EAD_1 field.
    /// The receiving peer has not authenticated this field yet. Reserve the
    /// local ID as for [`Self::start_with_suite`]; retain exact retry bytes.
    pub fn start_with_suite_and_ead(
        identity: &Identity,
        peer: PinnedPeer,
        local_id: ConnectionId,
        suite: CipherSuite,
        outgoing: &Ead,
        entropy: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(Self, Message), Error> {
        check_identity(identity, &peer)?;
        let crypto = Crypto::fresh_with_suite(suite, entropy)?;
        let mut initiator =
            lakers::EdhocInitiator::new(crypto, EDHOCMethod::StatStat, suite.lakers());
        initiator.set_identity(identity.scalar(), identity.credential());
        let (state, message) =
            initiator.prepare_message_1(Some(local_id.lakers()), &outgoing.optional())?;
        Ok((
            Self {
                state,
                peer,
                local_principal: identity.peer().principal(),
                local_id,
                suite,
            },
            Message::from_buffer(&message)?,
        ))
    }

    /// Authenticates message 2 and prepares message 3 after current authorization.
    /// No session or exporter is available before message 4 is verified.
    pub fn receive_message_2(
        self,
        message: &Message,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(InitiatorConfirm, Message), Error> {
        self.receive_message_2_with_error(message, authorize)
            .map_err(|failure| failure.failure.error)
    }

    fn receive_message_2_with_error(
        self,
        message: &Message,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(InitiatorConfirm, Message), InitiatorFailure> {
        self.receive_message_2_processing(message, &Ead::new(), |_, _| false, authorize)
    }

    /// Authenticate message 2, process non-padding EAD_2 and prepare EAD_3.
    /// The handler receives the authenticated principal and returns whether it
    /// recognized and processed an item. False ignores elective items and
    /// aborts critical items. Padding never reaches the handler. Keep any
    /// handler state candidate-scoped until the full session is accepted.
    pub fn receive_message_2_with_ead(
        self,
        message: &Message,
        outgoing: &Ead,
        process: impl FnMut(&Principal, EadItem<'_>) -> bool,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(InitiatorConfirm, Message), Error> {
        self.receive_message_2_processing(message, outgoing, process, authorize)
            .map_err(|failure| failure.failure.error)
    }

    fn receive_message_2_processing(
        self,
        message: &Message,
        outgoing: &Ead,
        mut process: impl FnMut(&Principal, EadItem<'_>) -> bool,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(InitiatorConfirm, Message), InitiatorFailure> {
        let message = message.buffer()?;
        let (public_x, _) = lakers::parse_message_2(&message)?;
        crypto::validate_public_x(&public_x)?;
        let (state, cid, id, ead) = self.state.parse_message_2(&message)?;
        let peer_id = ConnectionId::from_lakers(cid)?;
        let transition = || -> Result<(InitiatorConfirm, Message), MessageFailure> {
            if peer_id == self.local_id {
                return Err(Error::Profile.into());
            }
            check_reference(&id, &self.peer).map_err(|error| MessageFailure {
                error,
                code: PeerErrorCode::UnknownCredential,
            })?;
            let state = state.verify_message_2(self.peer.credential())?;
            Ead::process(&ead, |item| process(&self.peer.principal(), item))?;
            if !authorize(&self.peer.principal()) {
                return Err(Error::Unauthorized.into());
            }
            let (state, message, _) =
                state.prepare_message_3(CredentialTransfer::ByReference, &outgoing.optional())?;
            Ok((
                InitiatorConfirm {
                    state,
                    peer: self.peer,
                    local_principal: self.local_principal,
                    local_id: self.local_id,
                    peer_id,
                    suite: self.suite,
                },
                Message::from_buffer(&message)?,
            ))
        };
        transition().map_err(|failure| InitiatorFailure {
            failure,
            peer_id: Some(peer_id),
        })
    }
}

/// Initiator awaiting mandatory explicit key confirmation in message 4.
pub struct InitiatorConfirm {
    state: lakers::EdhocInitiatorWaitM4<Crypto>,
    peer: PinnedPeer,
    local_principal: Principal,
    local_id: ConnectionId,
    peer_id: ConnectionId,
    suite: CipherSuite,
}

impl InitiatorConfirm {
    /// Returns the responder's authenticated connection identifier for routing message 3.
    #[must_use]
    pub const fn peer_connection_id(&self) -> ConnectionId {
        self.peer_id
    }

    /// Verifies message 4 and checks authorization again before exposing keys.
    pub fn receive_message_4(
        self,
        message: &Message,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<Session, Error> {
        self.receive_message_4_with_ead(message, |_, _| false, authorize)
    }

    /// Verify mandatory message 4 and process authenticated non-padding EAD_4.
    /// Handler semantics and candidate-state rules match
    /// [`Initiator::receive_message_2_with_ead`]. No keys are exposed on refusal.
    pub fn receive_message_4_with_ead(
        self,
        message: &Message,
        mut process: impl FnMut(&Principal, EadItem<'_>) -> bool,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<Session, Error> {
        let (state, ead) = self.state.process_message_4(&message.buffer()?)?;
        Ead::process(&ead, |item| process(&self.peer.principal(), item))?;
        if !authorize(&self.peer.principal()) {
            return Err(Error::Unauthorized);
        }
        Session::derive(
            Exporter::new(state.into_prk_exporter()),
            self.local_id,
            self.peer_id,
            self.local_principal,
            self.peer,
            self.suite,
        )
    }
}

/// Responder awaiting the initiator's authenticated message 3.
pub struct Responder {
    state: lakers::EdhocResponderWaitM3<Crypto>,
    peer: PinnedPeer,
    local_principal: Principal,
    local_id: ConnectionId,
    peer_id: ConnectionId,
    suite: CipherSuite,
}

impl Responder {
    /// Checks the supported profile and peer point, then prepares message 2.
    /// The local connection ID is one and must be reserved outside live sessions.
    pub fn receive_message_1(
        identity: &Identity,
        peer: PinnedPeer,
        message: &Message,
        entropy: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(Self, Message), Error> {
        Self::receive_message_1_with_id(identity, peer, ConnectionId::RESPONDER, message, entropy)
    }

    /// Prepares message 2 with a caller-reserved local connection identifier.
    /// Reserve this ID outside live EDHOC sessions and OSCORE recipient IDs
    /// without an ID Context. It must differ from the initiator's message 1 ID.
    pub fn receive_message_1_with_id(
        identity: &Identity,
        peer: PinnedPeer,
        local_id: ConnectionId,
        message: &Message,
        entropy: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(Self, Message), Error> {
        Self::receive_message_1_with_ead(
            identity,
            peer,
            local_id,
            message,
            &Ead::new(),
            |_| false,
            entropy,
        )
    }

    /// Prepare EAD_2 after processing non-padding EAD_1 with a reserved ID.
    /// Message 1 is unauthenticated: the handler must grant no trust or durable
    /// effects. Its true/false semantics match the authenticated EAD handlers.
    pub fn receive_message_1_with_ead(
        identity: &Identity,
        peer: PinnedPeer,
        local_id: ConnectionId,
        message: &Message,
        outgoing: &Ead,
        process: impl FnMut(EadItem<'_>) -> bool,
        entropy: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(Self, Message), Error> {
        check_identity(identity, &peer)?;
        let (responder, message) = RegistryResponder::receive_message_1_with_ead(
            identity, local_id, message, outgoing, process, entropy,
        )?;
        Ok((
            Self {
                state: responder.state,
                peer,
                local_principal: responder.local_principal,
                local_id,
                peer_id: responder.peer_id,
                suite: responder.suite,
            },
            message,
        ))
    }

    /// Authenticates message 3, checks current authorization and prepares message 4.
    /// The caller must retain message 4 for exact retransmission until delivery.
    pub fn receive_message_3(
        self,
        message: &Message,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(Session, Message), Error> {
        self.receive_message_3_with_error(message, authorize)
            .map_err(|failure| failure.error)
    }

    fn receive_message_3_with_error(
        self,
        message: &Message,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(Session, Message), MessageFailure> {
        self.receive_message_3_processing(message, &Ead::new(), |_, _| false, authorize)
    }

    /// Authenticate message 3, process non-padding EAD_3 and prepare EAD_4.
    /// Handler semantics and candidate-state rules match
    /// [`Initiator::receive_message_2_with_ead`]. Retain exact message-4 retries.
    pub fn receive_message_3_with_ead(
        self,
        message: &Message,
        outgoing: &Ead,
        process: impl FnMut(&Principal, EadItem<'_>) -> bool,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(Session, Message), Error> {
        self.receive_message_3_processing(message, outgoing, process, authorize)
            .map_err(|failure| failure.error)
    }

    fn receive_message_3_processing(
        self,
        message: &Message,
        outgoing: &Ead,
        mut process: impl FnMut(&Principal, EadItem<'_>) -> bool,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(Session, Message), MessageFailure> {
        let (state, id, ead) = self.state.parse_message_3(&message.buffer()?)?;
        check_reference(&id, &self.peer).map_err(|error| MessageFailure {
            error,
            code: PeerErrorCode::UnknownCredential,
        })?;
        let (state, _) = state.verify_message_3(self.peer.credential())?;
        Ead::process(&ead, |item| process(&self.peer.principal(), item))?;
        if !authorize(&self.peer.principal()) {
            return Err(Error::Unauthorized.into());
        }
        let (state, message) = state.prepare_message_4(&outgoing.optional())?;
        Ok((
            Session::derive(
                Exporter::new(state.into_prk_exporter()),
                self.local_id,
                self.peer_id,
                self.local_principal,
                self.peer,
                self.suite,
            )?,
            Message::from_buffer(&message)?,
        ))
    }
}

/// Responder deferring peer selection until message 3 exposes its lookup hint.
///
/// Message 1 supplies routing state and an ephemeral point, never a credential
/// identity. Bound admission and address validation before constructing this
/// state. The registry callback returns installed credentials only; application
/// permissions remain a check against the authenticated full principal.
pub struct RegistryResponder {
    state: lakers::EdhocResponderWaitM3<Crypto>,
    local_principal: Principal,
    local_public_x: [u8; 32],
    local_id: ConnectionId,
    peer_id: ConnectionId,
    suite: CipherSuite,
}

impl RegistryResponder {
    /// Checks the bounded profile and prepares message 2 with a reserved local ID.
    /// The ID must be unused by pending handshakes, retained replies and live
    /// OSCORE recipients, and must differ from the initiator's connection ID.
    pub fn receive_message_1(
        identity: &Identity,
        local_id: ConnectionId,
        message: &Message,
        entropy: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(Self, Message), Error> {
        Self::receive_message_1_with_ead(
            identity,
            local_id,
            message,
            &Ead::new(),
            |_| false,
            entropy,
        )
    }

    /// Process unauthenticated EAD_1 and prepare EAD_2 before peer lookup.
    /// Handler state must remain provisional; message 1 proves no identity.
    /// False ignores elective items and refuses critical ones before entropy.
    pub fn receive_message_1_with_ead(
        identity: &Identity,
        local_id: ConnectionId,
        message: &Message,
        outgoing: &Ead,
        process: impl FnMut(EadItem<'_>) -> bool,
        entropy: impl FnMut(&mut [u8]) -> bool,
    ) -> Result<(Self, Message), Error> {
        message_1_peer_id(message)?;
        let message = message.buffer()?;
        let (method, suites, public_x, cid, ead) = lakers::parse_message_1(&message)?;
        let peer_id = ConnectionId::from_lakers(cid)?;
        let suite = CipherSuite::selected(suites.as_slice()).ok_or(Error::Profile)?;
        if method != 3 || peer_id == local_id {
            return Err(Error::Profile);
        }
        Ead::process(&ead, process)?;
        crypto::validate_public_x(&public_x)?;
        let responder = lakers::EdhocResponder::new(
            Crypto::fresh_with_suite(suite, entropy)?,
            EDHOCMethod::StatStat,
            identity.scalar(),
            identity.credential(),
        );
        let (state, _, _) = responder.process_message_1(&message)?;
        let (state, message) = state.prepare_message_2(
            CredentialTransfer::ByReference,
            Some(local_id.lakers()),
            &outgoing.optional(),
        )?;
        Ok((
            Self {
                state,
                local_principal: identity.peer().principal(),
                local_public_x: identity.public_x(),
                local_id,
                peer_id,
                suite,
            },
            Message::from_buffer(&message)?,
        ))
    }

    /// Resolves a lookup hint, verifies possession, checks policy and creates M4.
    /// Unknown or ambiguous references fail closed. The authorization callback
    /// runs only after MAC verification, receiving the full installed principal.
    /// Retain the exact message 4 and finish its send before exposing the session.
    pub fn receive_message_3(
        self,
        message: &Message,
        resolve: impl FnOnce(CredentialReference) -> Option<PinnedPeer>,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(Session, Message), Error> {
        self.receive_message_3_with_error(message, resolve, authorize)
            .map_err(|failure| failure.error)
    }

    fn receive_message_3_with_error(
        self,
        message: &Message,
        resolve: impl FnOnce(CredentialReference) -> Option<PinnedPeer>,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(Session, Message), MessageFailure> {
        self.receive_message_3_processing(message, resolve, &Ead::new(), |_, _| false, authorize)
    }

    /// Resolve and authenticate the peer before processing non-padding EAD_3,
    /// checking authorization and preparing EAD_4. The handler receives the
    /// verified full principal; a lookup hint alone never reaches it. Handler
    /// semantics match [`Initiator::receive_message_2_with_ead`].
    pub fn receive_message_3_with_ead(
        self,
        message: &Message,
        resolve: impl FnOnce(CredentialReference) -> Option<PinnedPeer>,
        outgoing: &Ead,
        process: impl FnMut(&Principal, EadItem<'_>) -> bool,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(Session, Message), Error> {
        self.receive_message_3_processing(message, resolve, outgoing, process, authorize)
            .map_err(|failure| failure.error)
    }

    fn receive_message_3_processing(
        self,
        message: &Message,
        resolve: impl FnOnce(CredentialReference) -> Option<PinnedPeer>,
        outgoing: &Ead,
        mut process: impl FnMut(&Principal, EadItem<'_>) -> bool,
        authorize: impl FnOnce(&Principal) -> bool,
    ) -> Result<(Session, Message), MessageFailure> {
        let (state, id, ead) = self.state.parse_message_3(&message.buffer()?)?;
        let reference = CredentialReference::from_id(&id)?;
        let peer = resolve(reference).ok_or(MessageFailure {
            error: Error::Authentication,
            code: PeerErrorCode::UnknownCredential,
        })?;
        check_reference(&id, &peer).map_err(|error| MessageFailure {
            error,
            code: PeerErrorCode::UnknownCredential,
        })?;
        if peer.public_x() == self.local_public_x {
            return Err(Error::SelfPeer.into());
        }
        let (state, _) = state.verify_message_3(peer.credential())?;
        Ead::process(&ead, |item| process(&peer.principal(), item))?;
        if !authorize(&peer.principal()) {
            return Err(Error::Unauthorized.into());
        }
        let (state, message) = state.prepare_message_4(&outgoing.optional())?;
        Ok((
            Session::derive(
                Exporter::new(state.into_prk_exporter()),
                self.local_id,
                self.peer_id,
                self.local_principal,
                peer,
                self.suite,
            )?,
            Message::from_buffer(&message)?,
        ))
    }
}

/// Local and authenticated peer identities with a fresh OSCORE context for one App.
pub struct Session {
    context: SecurityContext,
    exporter: Exporter,
    principal: Principal,
    local_principal: Principal,
    suite: CipherSuite,
}

impl Session {
    fn derive(
        exporter: Exporter,
        local_id: ConnectionId,
        peer_id: ConnectionId,
        local_principal: Principal,
        peer: PinnedPeer,
        suite: CipherSuite,
    ) -> Result<Self, Error> {
        use p256::elliptic_curve::zeroize::Zeroizing;

        let mut secret = Zeroizing::new([0; 16]);
        let mut salt = Zeroizing::new([0; 8]);
        exporter
            .export(0, &[], secret.as_mut())
            .map_err(|_| Error::Derivation)?;
        exporter
            .export(1, &[], salt.as_mut())
            .map_err(|_| Error::Derivation)?;
        let context = SecurityContext::derive(DeriveParams {
            master_secret: secret.as_ref(),
            master_salt: salt.as_ref(),
            sender_id: peer_id.as_bytes(),
            recipient_id: local_id.as_bytes(),
            id_context: &[],
        })
        .map_err(|_| Error::Derivation)?;
        Ok(Self {
            context,
            exporter,
            principal: peer.principal(),
            local_principal,
            suite,
        })
    }

    /// Returns the peer identity authenticated by the completed exchange.
    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    /// Cipher suite authenticated by the completed EDHOC transcript.
    /// Check a deployment's minimum handshake profile before handing off keys.
    #[must_use]
    pub const fn cipher_suite(&self) -> CipherSuite {
        self.suite
    }

    /// Full principal of the local credential used to authenticate this exchange.
    /// Check it against the caller's current local identity binding before handoff;
    /// [`PeerTrust::accept_session`] verifies both local and peer trust bindings.
    #[must_use]
    pub const fn local_principal(&self) -> &Principal {
        &self.local_principal
    }

    /// Application-key exporter for this authenticated, authorized exchange.
    /// Its lifetime and any exported keys must follow the same current policy
    /// as the OSCORE context. It is unavailable on incomplete handshake states.
    ///
    /// ```compile_fail
    /// use coaptic::provisioning::InitiatorConfirm;
    /// fn premature(state: &InitiatorConfirm) {
    ///     let _ = state.exporter();
    /// }
    /// ```
    #[must_use]
    pub const fn exporter(&self) -> &Exporter {
        &self.exporter
    }

    /// Moves the fresh context and peer identity to the caller.
    /// Bind a secure App or install a fresh association and carry this identity into
    /// its authorization policy.
    /// Use [`PeerTrust::accept_session`] before this move when enforcing durable
    /// trust; the local identity metadata is no longer available afterward.
    pub fn into_parts(self) -> (SecurityContext, Principal) {
        (self.context, self.principal)
    }

    /// Moves the fresh context, authenticated peer and application-key exporter.
    /// Check current local/peer trust and suite policy before this handoff, as
    /// for [`Self::into_parts`]. The caller owns revocation and destruction of
    /// both context and exporter, including any application keys it derives.
    pub fn into_parts_with_exporter(self) -> (SecurityContext, Principal, Exporter) {
        (self.context, self.principal, self.exporter)
    }
}

macro_rules! redacted_debug {
    ($($name:ident),+) => {$ (
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+};
}

redacted_debug!(
    Initiator,
    InitiatorConfirm,
    Responder,
    RegistryResponder,
    Session
);

#[cfg(test)]
mod conn_id_tests;

#[cfg(test)]
mod ead_tests;

#[cfg(test)]
mod tests;
