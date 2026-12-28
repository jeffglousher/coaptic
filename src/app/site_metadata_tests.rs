extern crate std;

use super::*;
use crate::link_format::{self, Extension, SizeEstimate};
use crate::message::decode;
use crate::storage::Endpoint;

const EMPTY: Metadata<'static> = Metadata {
    resource_types: None,
    interfaces: None,
    content_formats: &[],
    size_estimate: None,
    observable: false,
    extensions: &[],
};
static SENSOR: Metadata<'static> = Metadata {
    resource_types: Some("temperature-c"),
    interfaces: Some("sensor"),
    content_formats: &[0, 50],
    size_estimate: Some(1024),
    observable: true,
    extensions: &[Extension {
        name: "title",
        value: Some("Kitchen \"sensor\""),
    }],
};
static INVALID: Metadata<'static> = Metadata {
    resource_types: Some("bad value!"),
    ..EMPTY
};
static LARGE: Metadata<'static> = Metadata {
    extensions: &[Extension {
        name: "title",
        value: Some(
            "An intentionally long static descriptor for a discovery catalog which does not fit the one-route default scratch budget and must produce an explicit capacity refusal.",
        ),
    }],
    ..EMPTY
};

fn handler(_: Request<'_>) -> Response<'static> {
    Response::content(b"ready")
}

fn dispatch<'a, const N: usize>(site: &Site<N>, scratch: &'a mut [u8]) -> Response<'a> {
    let wire = b"\x40\x01\x00\x01\xbb.well-known\x04core";
    let request = crate::app::request::DecodedTestRequest::new(
        decode(wire).unwrap(),
        Endpoint::v4([192, 0, 2, 1], 5683),
    )
    .unwrap();
    let request = request.view();
    site.dispatch(request, scratch)
}

#[test]
fn registered_metadata_reaches_discovery_and_changes_catalog_etag() {
    let mut site = Site::<1>::new();
    site.route("t", super::super::get(handler))
        .well_known_core();
    let mut scratch = LinkFormatScratch::<1>::new();
    let response = dispatch(&site, scratch.as_mut());
    let old_etag: [u8; 4] = response.etag_bytes().unwrap().try_into().unwrap();
    assert_eq!(response.payload(), b"</t>");

    site.set_discovery_metadata("t", Some(&SENSOR)).unwrap();
    let response = dispatch(&site, scratch.as_mut());
    assert_eq!(response.code(), Code::CONTENT);
    assert_eq!(response.format(), Some(ContentFormat::LINK_FORMAT));
    assert_ne!(response.etag_bytes(), Some(old_etag.as_slice()));
    let text = core::str::from_utf8(response.payload()).unwrap();
    let link = link_format::parse(text).next().unwrap().unwrap();
    assert_eq!(link.target(), "/t");
    assert_eq!(link.resource_types().next(), Some("temperature-c"));
    assert_eq!(link.interfaces().next(), Some("sensor"));
    assert_eq!(
        link.content_formats().collect::<std::vec::Vec<_>>(),
        [0, 50]
    );
    assert_eq!(link.size_estimate(), Some(SizeEstimate::Bytes(1024)));
    assert!(link.observable());
    assert_eq!(
        link.value("title")
            .unwrap()
            .chars()
            .collect::<std::string::String>(),
        "Kitchen \"sensor\""
    );
}

#[test]
fn refused_metadata_preserves_existing_value_and_missing_route_is_explicit() {
    let mut site = Site::<1>::new();
    site.route("t", super::super::get(handler))
        .well_known_core();
    site.set_discovery_metadata("t", Some(&SENSOR)).unwrap();
    assert_eq!(
        site.set_discovery_metadata("t", Some(&INVALID)).err(),
        Some(RouteError::Metadata(link_format::Error::Syntax))
    );
    assert_eq!(
        site.set_discovery_metadata("missing", Some(&SENSOR)).err(),
        Some(RouteError::NotFound)
    );
    assert_eq!(
        site.set_discovery_metadata("..", None).err(),
        Some(RouteError::Path(PathError::DotSegment))
    );
    let mut scratch = LinkFormatScratch::<1>::new();
    assert!(
        core::str::from_utf8(dispatch(&site, scratch.as_mut()).payload())
            .unwrap()
            .contains("temperature-c")
    );
}

#[test]
fn replacement_preserves_metadata_removal_and_clear_release_it() {
    let mut site = Site::<1>::new();
    site.route("t", super::super::get(handler))
        .well_known_core();
    site.set_discovery_metadata("t", Some(&SENSOR)).unwrap();
    site.try_route("t", super::super::get(handler)).unwrap();
    let mut scratch = LinkFormatScratch::<1>::new();
    assert!(
        dispatch(&site, scratch.as_mut())
            .payload()
            .ends_with(b";title=\"Kitchen \\\"sensor\\\"\"")
    );
    site.set_discovery_metadata("t", None).unwrap();
    assert_eq!(dispatch(&site, scratch.as_mut()).payload(), b"</t>");
    site.set_discovery_metadata("t", Some(&SENSOR)).unwrap();
    assert_eq!(site.remove_route("t"), Ok(true));
    site.route("new", super::super::get(handler));
    assert_eq!(dispatch(&site, scratch.as_mut()).payload(), b"</new>");
}

#[test]
fn metadata_overflow_refuses_then_caller_budget_or_removal_recovers() {
    let mut site = Site::<1>::new();
    site.route("t", super::super::get(handler))
        .well_known_core();
    site.set_discovery_metadata("t", Some(&LARGE)).unwrap();
    let mut scratch = LinkFormatScratch::<1>::new();
    let refused = dispatch(&site, scratch.as_mut());
    assert_eq!(refused.code(), Code::INTERNAL_SERVER_ERROR);
    assert!(refused.payload().is_empty());
    let mut larger = [0; 256];
    let accepted = dispatch(&site, &mut larger);
    assert_eq!(accepted.code(), Code::CONTENT);
    assert!(accepted.payload().len() > link_format_capacity::<1>());
    assert_eq!(
        link_format::parse(core::str::from_utf8(accepted.payload()).unwrap()).count(),
        1
    );
    site.set_discovery_metadata("t", None).unwrap();
    assert_eq!(dispatch(&site, scratch.as_mut()).payload(), b"</t>");
}

#[test]
fn metadata_adds_only_one_pointer_to_each_route_and_no_catalog_buffer() {
    use core::mem::size_of;
    let word = size_of::<usize>();
    assert_eq!(size_of::<Option<&'static Metadata<'static>>>(), word);
    assert!(size_of::<Entry>() <= size_of::<(Path<'static>, MethodRouter)>() + word);
    assert_eq!(link_format_capacity::<1>(), INLINE_PAYLOAD);
    std::println!(
        "entry={} descriptor={} site1={} site8={} scratch1={}",
        size_of::<Entry>(),
        size_of::<Metadata<'static>>(),
        size_of::<Site<1>>(),
        size_of::<Site<8>>(),
        size_of::<LinkFormatScratch<1>>()
    );
}

fn dispatch_query<'a, const N: usize>(
    site: &Site<N>,
    queries: &[&[u8]],
    scratch: &'a mut [u8],
) -> Response<'a> {
    use crate::message::{Message, MessageId, Opt, OptionNumber, OptionsBuilder, Type, encode};
    let mut opts = OptionsBuilder::<10>::new();
    opts.push(Opt::uri_path(".well-known")).unwrap();
    opts.push(Opt::uri_path("core")).unwrap();
    for query in queries {
        opts.push(Opt::new(OptionNumber::URI_QUERY, query)).unwrap();
    }
    let message =
        Message::new(Type::Confirmable, Code::GET, MessageId::new(1)).with_options(opts.as_slice());
    let mut wire = [0u8; 256];
    let len = encode(&message, &mut wire).unwrap();
    let request = crate::app::request::DecodedTestRequest::new(
        decode(&wire[..len]).unwrap(),
        Endpoint::v4([192, 0, 2, 1], 5683),
    )
    .unwrap();
    site.dispatch(request.view(), scratch)
}

#[test]
fn discovery_query_filtering_covers_core_attributes_prefixes_and_extensions() {
    static TEMP: Metadata<'static> = Metadata {
        resource_types: Some("temperature-c core.sen-temp"),
        interfaces: Some("sensor core.s"),
        content_formats: &[0, 50],
        size_estimate: Some(1024),
        observable: true,
        extensions: &[
            Extension {
                name: "title",
                value: Some("Kitchen \"sensor\""),
            },
            Extension {
                name: "ed-csuite",
                value: Some("0"),
            },
            Extension {
                name: "ed-csuite",
                value: Some("2"),
            },
            Extension {
                name: "osc",
                value: None,
            },
            Extension {
                name: "empty",
                value: Some(""),
            },
        ],
    };
    static LIGHT: Metadata<'static> = Metadata {
        resource_types: Some("light-lux"),
        interfaces: Some("actuator"),
        content_formats: &[40],
        size_estimate: Some(u64::MAX),
        observable: false,
        extensions: &[
            Extension {
                name: "rel",
                value: Some("alternate describedby"),
            },
            Extension {
                name: "rev",
                value: Some("parent canonical"),
            },
        ],
    };
    let mut site = Site::<3>::new();
    site.route("sensors/temp", super::super::get(handler))
        .route("sensors/light", super::super::get(handler))
        .route(&["a/b"], super::super::get(handler))
        .well_known_core();
    site.set_discovery_metadata("sensors/temp", Some(&TEMP))
        .unwrap();
    site.set_discovery_metadata("sensors/light", Some(&LIGHT))
        .unwrap();

    let mut scratch = [0u8; 512];
    let targets = |queries: &[&[u8]], scratch: &mut [u8]| -> std::vec::Vec<std::string::String> {
        let response = dispatch_query(&site, queries, scratch);
        assert_eq!(response.code(), Code::CONTENT);
        assert_eq!(response.format(), Some(ContentFormat::LINK_FORMAT));
        let text = core::str::from_utf8(response.payload()).unwrap();
        link_format::parse(text)
            .map(|link| std::string::String::from(link.unwrap().target()))
            .collect()
    };

    // Unfiltered returns every registered route.
    assert_eq!(
        targets(&[], &mut scratch),
        ["/sensors/temp", "/sensors/light", "/a%2Fb"]
    );
    // Multi-value rt/if/ct exact, prefix, and empty-prefix matching (case-insensitive names).
    assert_eq!(
        targets(&[b"rt=core.sen-temp"], &mut scratch),
        ["/sensors/temp"]
    );
    assert_eq!(targets(&[b"RT=temp*"], &mut scratch), ["/sensors/temp"]);
    assert_eq!(
        targets(&[b"rt=*"], &mut scratch),
        ["/sensors/temp", "/sensors/light"]
    );
    assert_eq!(targets(&[b"if=core.s"], &mut scratch), ["/sensors/temp"]);
    assert_eq!(targets(&[b"if=act*"], &mut scratch), ["/sensors/light"]);
    assert_eq!(targets(&[b"ct=50"], &mut scratch), ["/sensors/temp"]);
    assert_eq!(targets(&[b"ct=4*"], &mut scratch), ["/sensors/light"]);
    assert_eq!(
        targets(&[b"ct=00"], &mut scratch),
        std::vec::Vec::<std::string::String>::new()
    );
    assert_eq!(targets(&[b"sz=1024"], &mut scratch), ["/sensors/temp"]);
    assert_eq!(
        targets(&[b"sz=18446744073709551615"], &mut scratch),
        ["/sensors/light"]
    );
    assert_eq!(targets(&[b"sz=18446*"], &mut scratch), ["/sensors/light"]);
    // Flag attributes match empty prefix only; empty quoted value matches both empty and empty prefix.
    assert_eq!(targets(&[b"obs=*"], &mut scratch), ["/sensors/temp"]);
    assert_eq!(
        targets(&[b"obs="], &mut scratch),
        std::vec::Vec::<std::string::String>::new()
    );
    assert_eq!(
        targets(&[b"obs=1"], &mut scratch),
        std::vec::Vec::<std::string::String>::new()
    );
    assert_eq!(targets(&[b"osc=*"], &mut scratch), ["/sensors/temp"]);
    assert_eq!(
        targets(&[b"osc="], &mut scratch),
        std::vec::Vec::<std::string::String>::new()
    );
    assert_eq!(targets(&[b"empty="], &mut scratch), ["/sensors/temp"]);
    assert_eq!(targets(&[b"empty=*"], &mut scratch), ["/sensors/temp"]);
    // Extension logical text (unescaped quotes) and repeated attributes.
    assert_eq!(
        targets(&[b"title=Kitchen \"sensor\""], &mut scratch),
        ["/sensors/temp"]
    );
    assert_eq!(
        targets(&[b"title=Kitchen*"], &mut scratch),
        ["/sensors/temp"]
    );
    assert_eq!(targets(&[b"ed-csuite=2"], &mut scratch), ["/sensors/temp"]);
    // Default rel="hosts" when absent vs explicit multi-value rel and rev.
    assert_eq!(
        targets(&[b"rel=hosts"], &mut scratch),
        ["/sensors/temp", "/a%2Fb"]
    );
    assert_eq!(
        targets(&[b"rel=described*"], &mut scratch),
        ["/sensors/light"]
    );
    assert_eq!(
        targets(&[b"rev=canonical"], &mut scratch),
        ["/sensors/light"]
    );
    assert_eq!(
        targets(&[b"rev=hosts"], &mut scratch),
        std::vec::Vec::<std::string::String>::new()
    );
    // Percent-encoded href exact, prefix, empty exact, and empty-prefix matching.
    assert_eq!(targets(&[b"href=/a%2Fb"], &mut scratch), ["/a%2Fb"]);
    assert_eq!(targets(&[b"href=/a%2F*"], &mut scratch), ["/a%2Fb"]);
    assert_eq!(
        targets(&[b"href="], &mut scratch),
        std::vec::Vec::<std::string::String>::new()
    );
    assert_eq!(
        targets(&[b"href=/a/b"], &mut scratch),
        std::vec::Vec::<std::string::String>::new()
    );
    assert_eq!(
        targets(&[b"href=/sensors*"], &mut scratch),
        ["/sensors/temp", "/sensors/light"]
    );
    assert_eq!(
        targets(&[b"href=*"], &mut scratch),
        ["/sensors/temp", "/sensors/light", "/a%2Fb"]
    );
    // Multiple query filters combine as logical AND.
    assert_eq!(
        targets(&[b"href=/sensors*", b"obs=*"], &mut scratch),
        ["/sensors/temp"]
    );
    assert_eq!(
        targets(
            &[b"href=/sensors*", b"rt=light-lux", b"obs=*"],
            &mut scratch
        ),
        std::vec::Vec::<std::string::String>::new()
    );
    // Missing '=' or empty name matches no route (zero-length Link Format payload).
    assert_eq!(
        targets(&[b"obs"], &mut scratch),
        std::vec::Vec::<std::string::String>::new()
    );
    assert_eq!(
        targets(&[b"=temp"], &mut scratch),
        std::vec::Vec::<std::string::String>::new()
    );
    // Invalid UTF-8 Uri-Query (first or later option) returns 4.00 without consuming scratch.
    let mut untouched = [0xAA; 16];
    let bad = dispatch_query(&site, &[&[0xFF]], &mut untouched);
    assert_eq!(bad.code(), Code::BAD_REQUEST);
    assert_eq!(untouched, [0xAA; 16]);
    let bad_second = dispatch_query(&site, &[b"rt=temp*", &[0xFF]], &mut untouched);
    assert_eq!(bad_second.code(), Code::BAD_REQUEST);
    assert_eq!(untouched, [0xAA; 16]);
}

#[test]
fn discovery_filtered_subset_changes_etag_and_fits_tight_scratch() {
    let mut site = Site::<2>::new();
    site.route("t", super::super::get(handler))
        .route("s", super::super::get(handler))
        .well_known_core();
    site.set_discovery_metadata("t", Some(&LARGE)).unwrap();
    let mut small = [0u8; 4];
    // Full catalog overflows because /t carries LARGE metadata.
    let overflow = dispatch(&site, &mut small);
    assert_eq!(overflow.code(), Code::INTERNAL_SERVER_ERROR);
    // Filtering to /s fits exact 4-byte scratch and returns a distinct ETag from empty.
    let filtered = dispatch_query(&site, &[b"href=/s"], &mut small);
    assert_eq!(filtered.code(), Code::CONTENT);
    assert_eq!(filtered.payload(), b"</s>");
    let s_etag = filtered.etag_bytes().unwrap().to_vec();
    let empty = dispatch_query(&site, &[b"rt=missing"], &mut []);
    assert_eq!(empty.code(), Code::CONTENT);
    assert!(empty.payload().is_empty());
    assert_ne!(empty.etag_bytes(), Some(s_etag.as_slice()));
}

fn dispatch_well_known_opts<'a, const N: usize>(
    site: &Site<N>,
    extra: &[crate::message::Opt<'_>],
    scratch: &'a mut [u8],
) -> Response<'a> {
    use crate::message::{Message, MessageId, Opt, OptionsBuilder, Type, encode};
    let mut opts = OptionsBuilder::<12>::new();
    opts.push(Opt::uri_path(".well-known")).unwrap();
    opts.push(Opt::uri_path("core")).unwrap();
    for option in extra {
        opts.push(*option).unwrap();
    }
    let message =
        Message::new(Type::Confirmable, Code::GET, MessageId::new(1)).with_options(opts.as_slice());
    let mut wire = [0u8; 256];
    let len = encode(&message, &mut wire).unwrap();
    let request = crate::app::request::DecodedTestRequest::new(
        decode(&wire[..len]).unwrap(),
        Endpoint::v4([192, 0, 2, 1], 5683),
    )
    .unwrap();
    site.dispatch(request.view(), scratch)
}

#[test]
fn discovery_enforces_accept_and_validates_etag() {
    use crate::message::{Opt, OptionNumber};

    let mut site = Site::<2>::new();
    site.route("t", super::super::get(handler))
        .route("s", super::super::get(handler))
        .well_known_core();
    site.set_discovery_metadata("t", Some(&SENSOR)).unwrap();

    let mut scratch = [0u8; 256];
    let full = dispatch(&site, &mut scratch);
    assert_eq!(full.code(), Code::CONTENT);
    let full_etag: [u8; 4] = full.etag_bytes().unwrap().try_into().unwrap();
    let full_body = full.payload().to_vec();

    // Accept: 40 (1-byte and padded 2-byte) succeeds.
    for accept_bytes in [&[40u8][..], &[0, 40][..]] {
        let resp = dispatch_well_known_opts(
            &site,
            &[Opt::new(OptionNumber::ACCEPT, accept_bytes)],
            &mut scratch,
        );
        assert_eq!(resp.code(), Code::CONTENT);
        assert_eq!(resp.format(), Some(ContentFormat::LINK_FORMAT));
        assert_eq!(resp.payload(), full_body.as_slice());
        assert_eq!(resp.etag_bytes(), Some(full_etag.as_slice()));
    }

    // Mismatched Accept refuses with 4.06 before touching scratch, even when catalog overflows.
    for accept_bytes in [&[][..], &[0][..], &[0, 0][..], &[50][..]] {
        let mut untouched = [0xAA; 4];
        let resp = dispatch_well_known_opts(
            &site,
            &[Opt::new(OptionNumber::ACCEPT, accept_bytes)],
            &mut untouched,
        );
        assert_eq!(resp.code(), Code::NOT_ACCEPTABLE);
        assert!(resp.payload().is_empty());
        assert_eq!(resp.format(), None);
        assert_eq!(untouched, [0xAA; 4]);
    }

    // Malformed or repeated Accept refuses with 4.02 before touching scratch.
    for extra in [
        &[Opt::new(OptionNumber::ACCEPT, &[0, 0, 40])][..],
        &[
            Opt::new(OptionNumber::ACCEPT, &[40]),
            Opt::new(OptionNumber::ACCEPT, &[40]),
        ][..],
    ] {
        let mut untouched = [0xBB; 4];
        let resp = dispatch_well_known_opts(&site, extra, &mut untouched);
        assert_eq!(resp.code(), Code::BAD_OPTION);
        assert_eq!(untouched, [0xBB; 4]);
    }

    // Matching ETag returns 2.03 Valid with echoed ETag and empty payload.
    let valid = dispatch_well_known_opts(&site, &[Opt::etag(&full_etag)], &mut scratch);
    assert_eq!(valid.code(), Code::VALID);
    assert!(valid.payload().is_empty());
    assert_eq!(valid.format(), None);
    assert_eq!(valid.etag_bytes(), Some(full_etag.as_slice()));

    // Multiple ETags match when any entry equals the current catalog ETag.
    let multi_valid = dispatch_well_known_opts(
        &site,
        &[Opt::etag(b"old1"), Opt::etag(&full_etag)],
        &mut scratch,
    );
    assert_eq!(multi_valid.code(), Code::VALID);
    assert_eq!(multi_valid.etag_bytes(), Some(full_etag.as_slice()));

    // Accept mismatch precedes ETag validation.
    let mismatch_with_etag = dispatch_well_known_opts(
        &site,
        &[Opt::etag(&full_etag), Opt::new(OptionNumber::ACCEPT, &[0])],
        &mut scratch,
    );
    assert_eq!(mismatch_with_etag.code(), Code::NOT_ACCEPTABLE);

    // Filtered catalog has its own ETag; unfiltered ETag does not validate it.
    let filtered_miss = dispatch_well_known_opts(
        &site,
        &[Opt::etag(&full_etag), Opt::uri_query("href=/s")],
        &mut scratch,
    );
    assert_eq!(filtered_miss.code(), Code::CONTENT);
    assert_eq!(filtered_miss.payload(), b"</s>");
    let s_etag: [u8; 4] = filtered_miss.etag_bytes().unwrap().try_into().unwrap();
    assert_ne!(s_etag, full_etag);

    let filtered_hit = dispatch_well_known_opts(
        &site,
        &[Opt::etag(&s_etag), Opt::uri_query("href=/s")],
        &mut scratch,
    );
    assert_eq!(filtered_hit.code(), Code::VALID);
    assert!(filtered_hit.payload().is_empty());
    assert_eq!(filtered_hit.etag_bytes(), Some(s_etag.as_slice()));

    // Empty filtered catalog also validates cleanly.
    let empty = dispatch_well_known_opts(&site, &[Opt::uri_query("rt=none")], &mut scratch);
    let empty_etag: [u8; 4] = empty.etag_bytes().unwrap().try_into().unwrap();
    let empty_hit = dispatch_well_known_opts(
        &site,
        &[Opt::etag(&empty_etag), Opt::uri_query("rt=none")],
        &mut scratch,
    );
    assert_eq!(empty_hit.code(), Code::VALID);
    assert_eq!(empty_hit.etag_bytes(), Some(empty_etag.as_slice()));

    // Metadata change invalidates the prior ETag.
    site.set_discovery_metadata("t", None).unwrap();
    let after_change = dispatch_well_known_opts(&site, &[Opt::etag(&full_etag)], &mut scratch);
    assert_eq!(after_change.code(), Code::CONTENT);
    assert_ne!(after_change.etag_bytes(), Some(full_etag.as_slice()));
}
