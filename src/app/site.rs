//! Bounded table of [`MethodRouter`](super::MethodRouter) routes.

use crate::link_format::Metadata;
use crate::message::{Code, ContentFormat, OptionNumber, OwnedToken, Token};
use crate::storage::ObserveResource;

use super::request::{IntoPath, MAX_PATH_SEGMENTS, Path, PathError, Request, path_from_into};
use super::response::{INLINE_PAYLOAD, RESPONSE_BODY, Response};
use super::routing::{Method, MethodRouter, SnapshotSource};

/// Default number of routes in a [`Site`] / [`App`](super::App).
pub const DEFAULT_ROUTES: usize = 8;

/// Refusal to register a route. Existing routes are unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteError {
    /// The supplied path is invalid.
    Path(PathError),
    /// No slot remains for a new path. Existing paths may still be replaced.
    Full,
    /// No route exists at the supplied metadata path.
    NotFound,
    /// Discovery metadata is malformed. Existing metadata is unchanged.
    Metadata(crate::link_format::Error),
}

/// Bytes budgeted for one RFC 6690 link plus a comma (`</short>,`).
///
/// The `/.well-known/core` scratch buffer is [`LinkFormatScratch`] /
/// [`link_format_capacity`]: `N ×` this, floored at [`super::INLINE_PAYLOAD`]
/// and capped at [`super::RESPONSE_BODY`]. A catalog that still does not
/// fit is 5.00, never a silently truncated list.
/// URI percent-encoding can expand each segment byte to three bytes; this
/// estimate is not a guarantee that every registered path fits discovery.
pub const LINK_FORMAT_PER_ROUTE: usize = 24;

/// Compile-time `/.well-known/core` payload bytes for a [`Site`] of `N` routes.
///
/// `[u8; link_format_capacity::<N>()]` is not a stable array length (the
/// bound depends on `N`). [`LinkFormatScratch`] is the stack buffer
/// [`App::poll`](super::App::poll) uses instead of `[u8; RESPONSE_BODY]`.
#[must_use]
pub const fn link_format_capacity<const N: usize>() -> usize {
    let n = N.saturating_mul(LINK_FORMAT_PER_ROUTE);
    if n < INLINE_PAYLOAD {
        INLINE_PAYLOAD
    } else if n > RESPONSE_BODY {
        RESPONSE_BODY
    } else {
        n
    }
}

const _: () =
    assert!(link_format_capacity::<DEFAULT_ROUTES>() == DEFAULT_ROUTES * LINK_FORMAT_PER_ROUTE);
const _: () = assert!(link_format_capacity::<1>() == INLINE_PAYLOAD);

/// Stack scratch for `/.well-known/core`, exposing [`link_format_capacity`] bytes.
///
/// `[u8; link_format_capacity::<N>()]` needs generic const exprs.
/// `[[u8; LINK_FORMAT_PER_ROUTE]; N]` is a legal const-generic array; when
/// that is below [`INLINE_PAYLOAD`], the 128-byte floor is used instead so
/// a few longer paths still fit. Overflow stays 5.00.
///
/// For default `N = 8` this is ~192 bytes, not [`RESPONSE_BODY`] (4096).
/// The backing enum reserves the larger of `N * LINK_FORMAT_PER_ROUTE` and
/// [`INLINE_PAYLOAD`], plus its discriminant. The [`RESPONSE_BODY`] ceiling
/// limits the exposed slice, not this backing storage: `N = 256` reserves over
/// 6144 bytes while exposing 4096. Include the full layout in stack budgets.
pub struct LinkFormatScratch<const N: usize> {
    inner: LinkFormatInner<N>,
}

enum LinkFormatInner<const N: usize> {
    /// `N × LINK_FORMAT_PER_ROUTE` when that is at least [`INLINE_PAYLOAD`].
    PerRoute([[u8; LINK_FORMAT_PER_ROUTE]; N]),
    /// [`INLINE_PAYLOAD`] floor when `N × 24` is smaller.
    Inline([u8; INLINE_PAYLOAD]),
}

impl<const N: usize> LinkFormatScratch<N> {
    /// Zeroed scratch for [`Site::dispatch`].
    #[must_use]
    pub const fn new() -> Self {
        let inner = if N.saturating_mul(LINK_FORMAT_PER_ROUTE) >= INLINE_PAYLOAD {
            LinkFormatInner::PerRoute([[0u8; LINK_FORMAT_PER_ROUTE]; N])
        } else {
            LinkFormatInner::Inline([0u8; INLINE_PAYLOAD])
        };
        Self { inner }
    }
}

impl<const N: usize> AsMut<[u8]> for LinkFormatScratch<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        let cap = link_format_capacity::<N>();
        match &mut self.inner {
            LinkFormatInner::PerRoute(chunks) => {
                let buf = chunks.as_flattened_mut();
                let n = cap.min(buf.len());
                &mut buf[..n]
            }
            LinkFormatInner::Inline(buf) => {
                let n = cap.min(buf.len());
                &mut buf[..n]
            }
        }
    }
}

impl<const N: usize> Default for LinkFormatScratch<N> {
    fn default() -> Self {
        Self::new()
    }
}

const WELL_KNOWN: &[&str] = &[".well-known", "core"];

struct Entry<T: OwnedToken = Token> {
    path: Path<'static>,
    methods: MethodRouter<T>,
    metadata: Option<&'static Metadata<'static>>,
}

/// Fixed table of path → method router.
///
/// `N` is the maximum number of paths (default 8). GET+PUT on one path
/// occupies one slot. Prefer [`crate::App::route`] / [`crate::app::AppBuilder::route`]
/// on the happy path. This is a routing table, not an Engine memory area
/// and not a shared application bag. `/.well-known/core` uses
/// [`LinkFormatScratch`] ([`link_format_capacity`]).
/// Use [`Self::try_route`] for recoverable registration at a resource boundary.
/// Each route retains one nullable pointer for discovery metadata (one machine
/// word). The descriptor, attribute slices and text are borrowed static data;
/// include their placement in application flash/RAM accounting. No metadata
/// payload buffer is added to the Site or its discovery scratch.
/// `T` selects the handlers' token type. The Site stores function pointers,
/// so choosing larger token storage does not enlarge the routing table.
pub struct Site<const N: usize = DEFAULT_ROUTES, T: OwnedToken = Token> {
    entries: [Option<Entry<T>>; N],
    len: usize,
    well_known: bool,
}

impl<const N: usize, T: OwnedToken> Site<N, T> {
    /// Empty site.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; N],
            len: 0,
            well_known: false,
        }
    }

    /// Number of registered routes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no routes are registered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether a further [`Self::route`] would panic (unless it replaces a path).
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.len >= N
    }

    /// Maximum routes (`N`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Whether [`Self::well_known_core`] is enabled.
    #[must_use]
    pub const fn has_well_known_core(&self) -> bool {
        self.well_known
    }

    /// Serve `/.well-known/core` from registered paths (RFC 6690 link-format).
    ///
    /// The catalog is written into [`LinkFormatScratch`] (sized by
    /// [`link_format_capacity`] for this `N`). Paths that do not fit
    /// yield 5.00; registered links are never dropped silently.
    pub const fn well_known_core(&mut self) -> &mut Self {
        self.well_known = true;
        self
    }

    /// Bind `methods` on Uri-Path `path`. Replaces an existing path.
    ///
    /// `path` is [`IntoPath`]: `&["sensors", "temp"]` or `"sensors/temp"`
    /// (leading `/` ignored). Empty segments are rejected.
    /// Use [`Self::try_route`] to handle refusal without panicking.
    ///
    /// # Panics
    ///
    /// If the table is full and `path` is new, if the path has more than
    /// [`MAX_PATH_SEGMENTS`] segments, or if a segment is empty.
    pub fn route(&mut self, path: impl IntoPath, methods: MethodRouter<T>) -> &mut Self {
        let path = expect_path(path);
        self.insert_route(path, methods).unwrap_or_else(|_| {
            panic!("site is full ({N} routes); bind with .routes::<M>() for a larger M")
        })
    }

    /// Register or replace a route without panicking on invalid paths or capacity.
    ///
    /// Refusal leaves all routes unchanged. Replacing an existing path succeeds
    /// even when full and retains its local route identity. No allocation occurs.
    pub fn try_route(
        &mut self,
        path: impl IntoPath,
        methods: MethodRouter<T>,
    ) -> Result<&mut Self, RouteError> {
        let path = path_from_into(path).map_err(RouteError::Path)?;
        self.insert_route(path, methods)
    }

    /// Checked registration of a static slash-separated path.
    pub fn try_route_path(
        &mut self,
        path: &'static str,
        methods: MethodRouter<T>,
    ) -> Result<&mut Self, RouteError> {
        self.try_route(path, methods)
    }

    /// Attach or clear borrowed discovery metadata on an existing route.
    ///
    /// Invalid paths/metadata or an absent route leave the Site unchanged.
    /// Replacing the handler on the same path preserves metadata; removing the
    /// route discards it. `observable` advertises a hint only and does not install
    /// an Observe handler. The serialized catalog still must fit dispatch scratch;
    /// overflow yields 5.00 instead of truncating or omitting attributes.
    pub fn set_discovery_metadata(
        &mut self,
        path: impl IntoPath,
        metadata: Option<&'static Metadata<'static>>,
    ) -> Result<&mut Self, RouteError> {
        let path = path_from_into(path).map_err(RouteError::Path)?;
        if let Some(metadata) = metadata {
            metadata.encoded_len().map_err(RouteError::Metadata)?;
        }
        let entry = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.path.matches(path.segments()))
            .ok_or(RouteError::NotFound)?;
        entry.metadata = metadata;
        Ok(self)
    }

    fn insert_route(
        &mut self,
        path: Path<'static>,
        methods: MethodRouter<T>,
    ) -> Result<&mut Self, RouteError> {
        for entry in self.entries.iter_mut().flatten() {
            if entry.path.matches(path.segments()) {
                entry.methods = methods;
                return Ok(self);
            }
        }
        if self.len >= N {
            return Err(RouteError::Full);
        }
        let index = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(RouteError::Full)?;
        self.entries[index] = Some(Entry {
            path,
            methods,
            metadata: None,
        });
        self.len += 1;
        Ok(self)
    }

    /// Remove a path and reclaim its slot, returning whether it was registered.
    ///
    /// Invalid paths leave the table unchanged. Remaining route identities are
    /// stable; entries are never compacted. Copies of a removed route's advanced
    /// resource identity become invalid and must not be reused.
    ///
    /// A standalone Site owns no protocol state. When borrowing a Site from an
    /// App, use [`App::remove_route`](super::App::remove_route) instead: it checks
    /// that App-owned work has drained before an identity can be reused.
    pub fn remove_route(&mut self, path: impl IntoPath) -> Result<bool, PathError> {
        let path = path_from_into(path)?;
        let Some(index) = self.route_index(path.segments()) else {
            return Ok(false);
        };
        self.remove_at(index);
        Ok(true)
    }

    pub(crate) fn route_index(&self, segments: &[&str]) -> Option<usize> {
        self.entries.iter().position(|entry| {
            entry
                .as_ref()
                .is_some_and(|entry| entry.path.matches(segments))
        })
    }

    pub(crate) fn remove_at(&mut self, index: usize) {
        debug_assert!(self.entries[index].is_some());
        self.entries[index] = None;
        self.len -= 1;
    }

    /// Bind `methods` on a `'static` URI-Path (`"/leds/0"`).
    ///
    /// Same as [`Self::route`] with a slash-separated string.
    ///
    /// # Panics
    ///
    /// Same as [`Self::route`].
    pub fn route_path(&mut self, path: &'static str, methods: MethodRouter<T>) -> &mut Self {
        self.route(path, methods)
    }

    /// Match `request`: handler, else 4.05 if the path exists, else 4.04.
    /// Unbound method and unknown path use RFC 9290 problem details (CBOR).
    ///
    /// `catalog` is scratch for `/.well-known/core` when the list exceeds
    /// [`INLINE_PAYLOAD`]. Unused for ordinary routes. Pass
    /// [`LinkFormatScratch`] (or any slice of
    /// [`link_format_capacity`]). A standalone caller may supply larger scratch
    /// for richer metadata; at most [`RESPONSE_BODY`] bytes are used. App's
    /// configured [`LinkFormatScratch`] budget is unchanged.
    /// Links encode decoded path segments as URI references without changing
    /// their boundaries (RFC 6690 section 2 and RFC 7252 section 6.5).
    /// Discovery `Uri-Query` options filter links per RFC 6690 section 4.1
    /// (`name=value` exact match, `name=prefix*` prefix match and `name=*`
    /// existence match across `href`, `rt`, `if`, `ct`, `sz`, `obs`, `rel` and
    /// extension attributes). Invalid UTF-8 query options return 4.00.
    /// An `Accept` option other than `application/link-format` (40) returns
    /// 4.06 before formatting; malformed or repeated `Accept` returns 4.02.
    /// A request `ETag` matching the formatted catalog's ETag returns 2.03
    /// Valid echoing that ETag without payload on initial discovery (not on
    /// `Block2` `NUM > 0` or `Q-Block2` follow-up/repair requests).
    /// General RFC 7252 critical-option admission runs in [`App`](super::App)
    /// before `Site::dispatch`; standalone callers enforce other critical
    /// option bounds themselves.
    #[must_use]
    pub fn dispatch<'a>(&self, request: Request<'_, T>, catalog: &'a mut [u8]) -> Response<'a, T> {
        self.dispatch_with_catalog(request, || catalog)
    }

    /// Obtain caller-owned scratch only after built-in discovery GET is selected.
    pub(crate) fn dispatch_with_catalog<'a>(
        &self,
        request: Request<'_, T>,
        catalog: impl FnOnce() -> &'a mut [u8],
    ) -> Response<'a, T> {
        for entry in self.entries.iter().flatten() {
            if !entry.path.matches(request.path()) {
                continue;
            }
            return match request.method() {
                Some(method) => entry.methods.call(method, request),
                None => Response::titled_problem(Code::METHOD_NOT_ALLOWED, "Method Not Allowed"),
            };
        }
        if self.well_known && path_is_well_known(request.path()) {
            return match request.method() {
                Some(Method::Get) => {
                    let mut accepted = None;
                    let mut bad_query = false;
                    let mut has_etag = false;
                    let mut is_block_followup = false;
                    for option in request.options() {
                        match option.number() {
                            OptionNumber::ETAG => has_etag = true,
                            OptionNumber::URI_QUERY => bad_query |= option.as_str().is_err(),
                            OptionNumber::ACCEPT => {
                                if accepted.is_some() || option.value().len() > 2 {
                                    return Response::bad_option(None);
                                }
                                let Ok(format) = option.as_uint16() else {
                                    return Response::bad_option(None);
                                };
                                accepted = Some(ContentFormat::new(format));
                            }
                            OptionNumber::BLOCK2 => {
                                is_block_followup |=
                                    option.as_block().is_ok_and(|value| value.num() != 0);
                            }
                            OptionNumber::Q_BLOCK2 => {
                                is_block_followup |= option
                                    .as_block()
                                    .is_ok_and(|value| value.num() != 0 || !value.more());
                            }
                            _ => {}
                        }
                    }
                    if bad_query {
                        return Response::titled_problem(Code::BAD_REQUEST, "Bad Request");
                    }
                    if accepted.is_some_and(|format| format != ContentFormat::LINK_FORMAT) {
                        return Response::new(Code::NOT_ACCEPTABLE);
                    }
                    link_format(self, request, catalog(), has_etag && !is_block_followup)
                }
                _ => Response::titled_problem(Code::METHOD_NOT_ALLOWED, "Method Not Allowed"),
            };
        }
        Response::titled_problem(Code::NOT_FOUND, "Not Found")
    }

    /// Stable local identity, selected by exact segment comparison.
    pub(crate) fn observe_resource(&self, segments: &[&str]) -> ObserveResource {
        self.route_index(segments)
            .map_or(ObserveResource::NONE, ObserveResource::app_route)
    }

    /// Snapshot fn for an opaque App route identity.
    pub(crate) fn observe_source(&self, resource: ObserveResource) -> Option<SnapshotSource<T>> {
        self.entries
            .get(resource.app_route_index()?)?
            .as_ref()?
            .methods
            .observe_source()
    }
}

impl<const N: usize, T: OwnedToken> Default for Site<N, T> {
    fn default() -> Self {
        Self::new()
    }
}

fn expect_path(path: impl IntoPath) -> Path<'static> {
    match path_from_into(path) {
        Ok(path) => path,
        Err(PathError::TooLong) => panic!(
            "URI-Path has more than {MAX_PATH_SEGMENTS} segments; shorten the path or raise MAX_PATH_SEGMENTS"
        ),
        Err(PathError::EmptySegment) => {
            panic!("URI-Path has an empty segment; omit extra slashes")
        }
        Err(PathError::DotSegment) => panic!("URI-Path has a forbidden dot segment"),
        Err(PathError::BadUtf8) => unreachable!("static &str is UTF-8"),
    }
}

fn path_is_well_known(path: &[&str]) -> bool {
    path == WELL_KNOWN
}

fn link_format<'a, const N: usize, T: OwnedToken>(
    site: &Site<N, T>,
    request: Request<'_, T>,
    storage: &'a mut [u8],
    validate_etag: bool,
) -> Response<'a, T> {
    let queries = request.uri_query();
    let cap = RESPONSE_BODY.min(storage.len());
    let buf = &mut storage[..cap];
    let mut n = 0usize;
    let mut first = true;
    for entry in site.entries.iter().flatten() {
        if !queries
            .clone()
            .all(|query| query.is_ok_and(|filter| matches_query_filter(entry, filter)))
        {
            continue;
        }
        if !first {
            if n >= buf.len() {
                return Response::internal_error();
            }
            buf[n] = b',';
            n += 1;
        }
        first = false;
        if !write_link(buf, &mut n, entry.path.segments()) {
            return Response::internal_error();
        }
        if let Some(metadata) = entry.metadata {
            match metadata.write_into(&mut buf[n..]) {
                Ok(written) => n += written,
                Err(_) => return Response::internal_error(),
            }
        }
    }
    let etag = catalog_etag(&buf[..n]);
    if validate_etag && request.etag().any(|tag| tag == etag) {
        return Response::new(Code::VALID).etag(&etag);
    }
    Response::new(Code::CONTENT)
        .payload_copy_full(&buf[..n])
        .content_format(ContentFormat::LINK_FORMAT)
        .etag(&etag)
}

fn matches_query_filter<T: OwnedToken>(entry: &Entry<T>, query: &str) -> bool {
    let Some((name, raw_value)) = query.split_once('=') else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    let (value, is_prefix) = match raw_value.strip_suffix('*') {
        Some(prefix) => (prefix, true),
        None => (raw_value, false),
    };
    if name.eq_ignore_ascii_case("href") {
        return matches_href(entry.path.segments(), value, is_prefix);
    }
    if name.eq_ignore_ascii_case("rt") {
        return entry
            .metadata
            .and_then(|metadata| metadata.resource_types)
            .is_some_and(|rt| matches_word_list(rt, value, is_prefix));
    }
    if name.eq_ignore_ascii_case("if") {
        return entry
            .metadata
            .and_then(|metadata| metadata.interfaces)
            .is_some_and(|iface| matches_word_list(iface, value, is_prefix));
    }
    if name.eq_ignore_ascii_case("ct") {
        return entry.metadata.is_some_and(|metadata| {
            let mut buf = [0u8; 20];
            metadata
                .content_formats
                .iter()
                .any(|&cf| matches_value(format_u64(u64::from(cf), &mut buf), value, is_prefix))
        });
    }
    if name.eq_ignore_ascii_case("sz") {
        return entry
            .metadata
            .and_then(|metadata| metadata.size_estimate)
            .is_some_and(|sz| {
                let mut buf = [0u8; 20];
                matches_value(format_u64(sz, &mut buf), value, is_prefix)
            });
    }
    if name.eq_ignore_ascii_case("obs") {
        return entry.metadata.is_some_and(|metadata| metadata.observable)
            && is_prefix
            && value.is_empty();
    }
    matches_extension_filter(entry.metadata, name, value, is_prefix)
}

fn matches_extension_filter(
    metadata: Option<&Metadata<'_>>,
    name: &str,
    value: &str,
    is_prefix: bool,
) -> bool {
    let is_relation = name.eq_ignore_ascii_case("rel") || name.eq_ignore_ascii_case("rev");
    let mut explicit_rel = false;
    if let Some(metadata) = metadata {
        for ext in metadata.extensions {
            if !ext.name.eq_ignore_ascii_case(name) {
                continue;
            }
            if name.eq_ignore_ascii_case("rel") {
                explicit_rel = true;
            }
            let matched = match ext.value {
                Some(text) if is_relation => matches_word_list(text, value, is_prefix),
                Some(text) => matches_value(text, value, is_prefix),
                None => is_prefix && value.is_empty(),
            };
            if matched {
                return true;
            }
        }
    }
    // RFC 6690 section 2.2: "hosts" is assumed when no explicit rel parameter is present.
    if name.eq_ignore_ascii_case("rel") && !explicit_rel {
        return matches_value("hosts", value, is_prefix);
    }
    false
}

fn matches_value(candidate: &str, value: &str, is_prefix: bool) -> bool {
    if is_prefix {
        candidate.starts_with(value)
    } else {
        candidate == value
    }
}

fn matches_word_list(words: &str, value: &str, is_prefix: bool) -> bool {
    let mut any = false;
    for word in words.split(' ').filter(|word| !word.is_empty()) {
        any = true;
        if matches_value(word, value, is_prefix) {
            return true;
        }
    }
    !any && matches_value(words, value, is_prefix)
}

fn format_u64(mut n: u64, buf: &mut [u8; 20]) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    core::str::from_utf8(&buf[i..]).unwrap_or("")
}

struct HrefMatcher<'a> {
    expected: &'a [u8],
    pos: usize,
    is_prefix: bool,
}

impl HrefMatcher<'_> {
    fn feed(&mut self, byte: u8) -> Option<bool> {
        if self.pos == self.expected.len() {
            return Some(self.is_prefix);
        }
        if self.expected[self.pos] != byte {
            return Some(false);
        }
        self.pos += 1;
        None
    }

    fn finish(self) -> bool {
        self.pos == self.expected.len()
    }
}

fn matches_href(segments: &[&str], value: &str, is_prefix: bool) -> bool {
    let mut matcher = HrefMatcher {
        expected: value.as_bytes(),
        pos: 0,
        is_prefix,
    };
    if segments.is_empty() {
        if let Some(done) = matcher.feed(b'/') {
            return done;
        }
    } else {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for segment in segments {
            if let Some(done) = matcher.feed(b'/') {
                return done;
            }
            for &byte in segment.as_bytes() {
                if uri_path_byte_is_literal(byte) {
                    if let Some(done) = matcher.feed(byte) {
                        return done;
                    }
                } else {
                    for encoded in [
                        b'%',
                        HEX[usize::from(byte >> 4)],
                        HEX[usize::from(byte & 15)],
                    ] {
                        if let Some(done) = matcher.feed(encoded) {
                            return done;
                        }
                    }
                }
            }
        }
    }
    matcher.finish()
}

#[cfg(test)]
#[path = "site_metadata_tests.rs"]
mod metadata_tests;

#[cfg(test)]
#[path = "lazy_catalog_tests.rs"]
mod lazy_catalog_tests;

#[cfg(test)]
#[path = "extended_handler_tests.rs"]
mod extended_handler_tests;

/// Identity of this catalog. RFC 9177 section 4.4 requires an ETag on every Q-Block2 payload.
fn catalog_etag(body: &[u8]) -> [u8; 4] {
    let mut hash = 0x811c_9dc5u32;
    for byte in body {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash.to_be_bytes()
}

fn link_bytes(segments: &[&str], limit: usize) -> Option<usize> {
    if segments.is_empty() {
        (limit >= 3).then_some(3)
    } else {
        segments.iter().try_fold(2usize, |total, segment| {
            let total = total.checked_add(1)?;
            if total > limit {
                return None;
            }
            segment.as_bytes().iter().try_fold(total, |n, &byte| {
                let n = n.checked_add(if uri_path_byte_is_literal(byte) { 1 } else { 3 })?;
                (n <= limit).then_some(n)
            })
        })
    }
}

fn uri_path_byte_is_literal(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

fn write_link(buf: &mut [u8], n: &mut usize, segments: &[&str]) -> bool {
    if link_bytes(segments, buf.len().saturating_sub(*n)).is_none() {
        return false;
    }
    buf[*n] = b'<';
    *n += 1;
    if segments.is_empty() {
        buf[*n] = b'/';
        *n += 1;
    } else {
        for segment in segments {
            buf[*n] = b'/';
            *n += 1;
            for &byte in segment.as_bytes() {
                if uri_path_byte_is_literal(byte) {
                    buf[*n] = byte;
                    *n += 1;
                } else {
                    const HEX: &[u8; 16] = b"0123456789ABCDEF";
                    buf[*n] = b'%';
                    buf[*n + 1] = HEX[usize::from(byte >> 4)];
                    buf[*n + 2] = HEX[usize::from(byte & 15)];
                    *n += 3;
                }
            }
        }
    }
    buf[*n] = b'>';
    *n += 1;
    true
}
