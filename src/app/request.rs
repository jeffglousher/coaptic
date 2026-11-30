//! [`Request`]: borrowed view of inbound work [`App::poll`](super::App::poll)
//! already holds.

use crate::error::ValueError;
use crate::message::{
    BlockValue, Code, ContentFormat, HopLimit, MessageId, NoResponse, Opt, OptionNumber, Options,
    OwnedToken, ParsedMessage, Precondition, Token, Type,
};
use crate::message::{OpaqueOptions, StringOptions};
use crate::storage::Endpoint;

use super::routing::Method;

/// Maximum Uri-Path segments stored on a [`Request`] or a site entry.
pub const MAX_PATH_SEGMENTS: usize = 8;

/// Failure to turn a bind or client path into Uri-Path segments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathError {
    /// A Uri-Path option value is not UTF-8.
    BadUtf8,
    /// More than [`MAX_PATH_SEGMENTS`] segments.
    TooLong,
    /// An empty segment (`""`, `"sensors//temp"`, or a trailing `/`).
    EmptySegment,
    /// A decoded Uri-Path segment is `"."` or `".."` (RFC 7252 section 5.10.1).
    DotSegment,
}

/// Convert a bind or client path into Uri-Path segments without allocating.
///
/// Accepts `&[&'static str]` (and `&[&'static str; N]`), or a `'static`
/// slash-separated string (`"sensors/temp"`). Leading `/` is ignored.
/// Empty segments (`""`, `"sensors//temp"`, trailing `/`) are
/// [`PathError::EmptySegment`]. Used by [`super::AppBuilder::route`] and
/// [`crate::App::get`] / [`crate::App::put`].
/// Decoded `"."` and `".."` segments are [`PathError::DotSegment`]. Inputs
/// are decoded segment values, not URI references: literal `%2E` stays `%2E`.
pub trait IntoPath {
    /// Fill `out` with Uri-Path segments. Returns the count.
    fn fill_path(self, out: &mut [&'static str]) -> Result<usize, PathError>;
}

impl IntoPath for &[&'static str] {
    fn fill_path(self, out: &mut [&'static str]) -> Result<usize, PathError> {
        path_from_segments(self, out)
    }
}

impl<const N: usize> IntoPath for &[&'static str; N] {
    fn fill_path(self, out: &mut [&'static str]) -> Result<usize, PathError> {
        path_from_segments(self, out)
    }
}

impl IntoPath for &'static str {
    fn fill_path(self, out: &mut [&'static str]) -> Result<usize, PathError> {
        split_path(self, out)
    }
}

/// Split a `'static` URI-Path (`"sensors/temp"` or `"/sensors/temp"`) into
/// Uri-Path segments.
///
/// Leading `/` is ignored. A remaining empty string is the root (zero
/// segments). Empty segments (`"sensors//temp"`, trailing `/`) are
/// [`PathError::EmptySegment`]. More segments than `out.len()` is
/// [`PathError::TooLong`].
/// Decoded `"."` and `".."` segments are [`PathError::DotSegment`].
pub fn split_path(path: &'static str, out: &mut [&'static str]) -> Result<usize, PathError> {
    let rest = path.trim_start_matches('/');
    if rest.is_empty() {
        return Ok(0);
    }
    let mut n = 0;
    for segment in rest.split('/') {
        if segment.is_empty() {
            return Err(PathError::EmptySegment);
        }
        reject_dot_segment(segment)?;
        if n >= out.len() {
            return Err(PathError::TooLong);
        }
        out[n] = segment;
        n += 1;
    }
    Ok(n)
}

fn path_from_segments(
    segments: &[&'static str],
    out: &mut [&'static str],
) -> Result<usize, PathError> {
    if segments.len() > out.len() {
        return Err(PathError::TooLong);
    }
    for (i, segment) in segments.iter().enumerate() {
        if segment.is_empty() {
            return Err(PathError::EmptySegment);
        }
        reject_dot_segment(segment)?;
        out[i] = *segment;
    }
    Ok(segments.len())
}

fn reject_dot_segment(segment: &str) -> Result<(), PathError> {
    if matches!(segment, "." | "..") {
        Err(PathError::DotSegment)
    } else {
        Ok(())
    }
}

pub(crate) fn path_from_into(path: impl IntoPath) -> Result<Path<'static>, PathError> {
    let mut segs = [""; MAX_PATH_SEGMENTS];
    let n = path.fill_path(&mut segs)?;
    let segments = segs.get(..n).ok_or(PathError::TooLong)?;
    Path::from_segments(segments)
}

/// Borrowed view of one inbound request.
///
/// Handlers see path, method, token, message ID, peer, options, and
/// [`Self::payload`] (this datagram). When Block1 / Q-Block1 has assembled
/// a complete body, [`Self::body`] borrows those bytes. Ordinary handlers
/// do not see Engine slot identifiers. The borrow lasts only for the
/// handler call — [`App::poll`](super::App::poll) encodes the
/// [`Response`](super::Response) and then releases.
///
/// ```
/// use coaptic::{Request, Response};
///
/// fn echo(req: Request<'_>) -> Response<'static> {
///     let body = req.body().unwrap_or(req.payload());
///     Response::content_copy(body)
/// }
/// # let _ = echo;
/// ```
/// `T` owns the complete request token; the default retains the compact
/// eight-byte capacity. The decoded options and body remain borrowed.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a, T: OwnedToken = Token> {
    // Keep T by value so Request has the same Send and Sync requirements as T.
    message: ParsedMessage<'a, T>,
    parts: &'a RequestParts<'a>,
}

/// Metadata scoped to dispatch, including the URI already validated on input.
#[derive(Debug)]
pub(crate) struct RequestParts<'a> {
    path: Path<'a>,
    queries: crate::message::OptionTail<'a>,
    peer: Endpoint,
    association: Option<&'a super::Association>,
    method: Option<Method>,
    body: Option<&'a [u8]>,
    retained_if_none_match: bool,
}

impl<'a> RequestParts<'a> {
    pub(crate) fn from_decoded(
        message: &ParsedMessage<'a, impl OwnedToken>,
        peer: Endpoint,
    ) -> Result<Self, PathError> {
        let mut uri = RequestUri::default();
        for (tail, option) in message.options().positioned() {
            uri.record(tail, option);
            if option.number() >= OptionNumber::URI_QUERY {
                break;
            }
        }
        Self::from_uri(message.code(), peer, uri)
    }

    pub(crate) fn from_uri(
        code: Code,
        peer: Endpoint,
        uri: RequestUri<'a>,
    ) -> Result<Self, PathError> {
        Ok(Self {
            path: uri.path?,
            queries: uri.queries,
            peer,
            association: None,
            method: Method::from_code(code),
            body: None,
            retained_if_none_match: false,
        })
    }

    pub(crate) fn set_handler_context(
        &mut self,
        body: Option<&'a [u8]>,
        association: Option<&'a super::Association>,
        retained_if_none_match: bool,
    ) {
        self.body = body;
        self.association = association;
        self.retained_if_none_match = retained_if_none_match;
    }

    pub(crate) fn view<'b, T: OwnedToken>(
        &'b self,
        message: ParsedMessage<'b, T>,
    ) -> Request<'b, T> {
        Request {
            message,
            parts: self,
        }
    }
}

#[cfg(test)]
pub(super) struct DecodedTestRequest<'a, T: OwnedToken> {
    parts: RequestParts<'a>,
    message: ParsedMessage<'a, T>,
}

#[cfg(test)]
impl<'a, T: OwnedToken> DecodedTestRequest<'a, T> {
    pub(super) fn new(message: ParsedMessage<'a, T>, peer: Endpoint) -> Result<Self, PathError> {
        let parts = RequestParts::from_decoded(&message, peer)?;
        Ok(Self { parts, message })
    }

    pub(super) fn view(&self) -> Request<'_, T> {
        self.parts.view(self.message)
    }
}

impl<'a, T: OwnedToken> Request<'a, T> {
    /// Authenticated association for this request, or None for unprotected/primary mode.
    pub const fn association(&self) -> Option<super::Association> {
        match self.parts.association {
            Some(association) => Some(*association),
            None => None,
        }
    }

    /// Request method, if `code` is a known class-0 method.
    #[must_use]
    pub const fn method(&self) -> Option<Method> {
        self.parts.method
    }

    /// Wire code (GET / PUT / …).
    #[must_use]
    pub const fn code(&self) -> Code {
        self.message.code()
    }

    /// Uri-Path segments in wire order (no leading slash).
    #[must_use]
    pub fn path(&self) -> &[&str] {
        self.parts.path.segments()
    }

    /// Remote peer that sent this datagram.
    #[must_use]
    pub const fn peer(&self) -> Endpoint {
        self.parts.peer.physical()
    }

    /// This datagram's payload (empty if the 0xFF marker is absent).
    ///
    /// For a Block1 fragment this is the current block, not the assembled
    /// body. See [`Self::body`].
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.message.payload()
    }

    /// Complete assembled request body, if Block1 / Q-Block1 filled an RX body area.
    ///
    /// `None` when this datagram is not a completed block-wise body.
    /// The slice borrows body-area memory for this handler call only.
    #[must_use]
    pub const fn body(&self) -> Option<&'a [u8]> {
        self.parts.body
    }

    /// Whether [`Self::body`] is present (including an empty complete body).
    #[must_use]
    pub const fn has_body(&self) -> bool {
        self.parts.body.is_some()
    }

    /// Token (echo this on the response).
    #[must_use]
    pub const fn token(&self) -> T {
        self.message.token()
    }

    /// Message ID (echo this on a piggybacked ACK).
    #[must_use]
    pub const fn message_id(&self) -> MessageId {
        self.message.message_id()
    }

    /// CON / NON / ACK / RST.
    #[must_use]
    pub const fn ty(&self) -> Type {
        self.message.ty()
    }

    /// Options in wire order.
    #[must_use]
    pub const fn options(&self) -> Options<'a> {
        self.message.options()
    }

    /// First option with `number`, if any.
    #[must_use]
    pub fn get_option(&self, number: OptionNumber) -> Option<Opt<'a>> {
        self.message.get_option(number)
    }

    /// Uri-Host, if present.
    #[must_use]
    pub fn uri_host(&self) -> Option<Result<&'a str, ValueError>> {
        self.message.uri_host()
    }

    /// Uri-Port, if present.
    #[must_use]
    pub fn uri_port(&self) -> Option<Result<u16, ValueError>> {
        self.message.uri_port()
    }

    /// Uri-Query values in wire order.
    #[must_use]
    pub fn uri_query(&self) -> StringOptions<'a> {
        StringOptions::queries_from(self.parts.queries)
    }

    /// Content-Format, if present.
    #[must_use]
    pub fn content_format(&self) -> Option<Result<ContentFormat, ValueError>> {
        self.message.content_format()
    }

    /// Accept, if present.
    #[must_use]
    pub fn accept(&self) -> Option<Result<ContentFormat, ValueError>> {
        self.message.accept()
    }

    /// Observe value, if present.
    #[must_use]
    pub fn observe(&self) -> Option<Result<u32, ValueError>> {
        self.message.observe()
    }

    /// GET or FETCH with Observe register (value 0).
    #[must_use]
    pub fn is_observe_register(&self) -> bool {
        self.message.is_observe_register()
    }

    /// GET or FETCH with Observe deregister (value 1).
    #[must_use]
    pub fn is_observe_deregister(&self) -> bool {
        self.message.is_observe_deregister()
    }

    /// ETag values in wire order.
    #[must_use]
    pub fn etag(&self) -> OpaqueOptions<'a> {
        self.message.etag()
    }

    /// If-Match values in wire order.
    #[must_use]
    pub fn if_match(&self) -> OpaqueOptions<'a> {
        self.message.if_match()
    }

    /// Effective If-None-Match, including NUM0 metadata on a complete
    /// Block1/Q-Block1 body. [`Self::message`] still exposes only the current datagram.
    #[must_use]
    pub fn if_none_match(&self) -> bool {
        self.parts.retained_if_none_match || self.message.if_none_match()
    }

    /// Classify effective If-Match / If-None-Match against the current state.
    /// The handler checks this atomically with its effect; the library does not
    /// invent 4.12. Complete Block1/Q-Block1 includes the retained NUM0 condition.
    #[must_use]
    pub fn precondition(&self, exists: bool, etag: Option<&[u8]>) -> Precondition {
        if self.parts.retained_if_none_match && exists {
            return Precondition::FailedIfNoneMatch;
        }
        match self.message.precondition(exists, etag) {
            Precondition::Unconditional if self.parts.retained_if_none_match => {
                Precondition::Satisfied
            }
            result => result,
        }
    }

    /// Block1, if present.
    #[must_use]
    pub fn block1(&self) -> Option<Result<BlockValue, ValueError>> {
        self.message.block1()
    }

    /// Q-Block1, if present.
    #[must_use]
    pub fn q_block1(&self) -> Option<Result<BlockValue, ValueError>> {
        self.message.q_block1()
    }

    /// Size1, if present.
    #[must_use]
    pub fn size1(&self) -> Option<Result<u32, ValueError>> {
        self.message.size1()
    }

    /// Request-Tag values in wire order.
    #[must_use]
    pub fn request_tag(&self) -> OpaqueOptions<'a> {
        self.message.request_tag()
    }

    /// Echo value, if present.
    #[must_use]
    pub fn echo(&self) -> Option<&'a [u8]> {
        self.message.echo()
    }

    /// Hop-Limit, if present.
    #[must_use]
    pub fn hop_limit(&self) -> Option<Result<HopLimit, ValueError>> {
        self.message.hop_limit()
    }

    /// No-Response, if present.
    #[must_use]
    pub fn no_response(&self) -> Option<Result<NoResponse, ValueError>> {
        self.message.no_response()
    }

    /// Current decoded datagram, without retained NUM0 conditions. Advanced: remaining options, Block2, …
    #[must_use]
    pub const fn message(&self) -> ParsedMessage<'a, T> {
        self.message
    }
}

/// Route segments and the start of the ordered query options in the same packet.
#[derive(Clone, Copy)]
pub(crate) struct RequestUri<'a> {
    path: Result<Path<'a>, PathError>,
    queries: crate::message::OptionTail<'a>,
}

impl Default for RequestUri<'_> {
    fn default() -> Self {
        Self {
            path: Ok(Path::empty()),
            queries: Default::default(),
        }
    }
}

impl<'a> RequestUri<'a> {
    pub(crate) fn record(&mut self, tail: crate::message::OptionTail<'a>, option: Opt<'a>) {
        match option.number() {
            OptionNumber::URI_PATH => {
                if let Ok(path) = &mut self.path
                    && let Err(error) = path.push_wire_segment(option)
                {
                    self.path = Err(error);
                }
            }
            OptionNumber::URI_QUERY if self.queries.is_empty() => self.queries = tail,
            _ => {}
        }
    }

    pub(crate) fn has_query(&self) -> bool {
        !self.queries.is_empty()
    }
}

/// Uri-Path segments, capped at [`MAX_PATH_SEGMENTS`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Path<'a> {
    segs: [&'a str; MAX_PATH_SEGMENTS],
    len: u8,
}

impl<'a> Path<'a> {
    pub(crate) const fn empty() -> Self {
        Self {
            segs: [""; MAX_PATH_SEGMENTS],
            len: 0,
        }
    }

    pub(crate) fn from_segments(segments: &[&'a str]) -> Result<Self, PathError> {
        if segments.len() > MAX_PATH_SEGMENTS {
            return Err(PathError::TooLong);
        }
        let mut path = Self::empty();
        for (i, segment) in segments.iter().enumerate() {
            if segment.is_empty() {
                return Err(PathError::EmptySegment);
            }
            reject_dot_segment(segment)?;
            path.segs[i] = segment;
        }
        path.len = segments.len() as u8;
        Ok(path)
    }

    fn push_wire_segment(&mut self, option: Opt<'a>) -> Result<(), PathError> {
        let segment = option.as_str().map_err(|_| PathError::BadUtf8)?;
        reject_dot_segment(segment)?;
        let slot = self
            .segs
            .get_mut(usize::from(self.len))
            .ok_or(PathError::TooLong)?;
        *slot = segment;
        self.len += 1;
        Ok(())
    }

    pub(crate) fn segments(&self) -> &[&'a str] {
        &self.segs[..usize::from(self.len)]
    }

    pub(crate) fn matches(&self, other: &[&str]) -> bool {
        self.segments() == other
    }
}
