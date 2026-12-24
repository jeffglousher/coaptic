//! Whole-object RAM ceilings for App and its owned storage.
//! Without blockwise, App omits body pools and the assembled-response hold.

use core::mem::size_of;

use coaptic::Response;
use coaptic::app::{
    App, DEFAULT_ROUTES, LINK_FORMAT_PER_ROUTE, LinkFormatScratch, RESPONSE_BODY,
    link_format_capacity,
};
use coaptic::profiles;
use coaptic::storage::{Memory, MemoryLayout, WithBodies};

#[test]
fn complete_app_layout() {
    // Whole-object ceilings, independent of implementation-derived allowances.
    // Four Calls, eight routes, no deferred rows, unit transport, inline pools.
    // Observe rows own a bounded 512-byte selection; no separate selection table.
    // SmallDevice retains its independent 12/13 KiB and 26/27 KiB ceilings below.
    assert!(size_of::<App<profiles::Default, ()>>() <= 29 * 1024);
    assert!(size_of::<App<profiles::Default, (), DEFAULT_ROUTES, true>>() <= 51 * 1024);
    assert!(size_of::<App<profiles::Constrained, ()>>() <= 19 * 1024);
    assert!(size_of::<App<profiles::Constrained, (), DEFAULT_ROUTES, true>>() <= 32 * 1024);
    println!(
        "layout pointer={} oscore={}",
        size_of::<usize>(),
        cfg!(feature = "oscore")
    );
    println!(
        "default memory={} datagram={} blockwise={}",
        size_of::<Memory<profiles::Default>>(),
        size_of::<App<profiles::Default, ()>>(),
        size_of::<App<profiles::Default, (), DEFAULT_ROUTES, true>>()
    );
    println!(
        "constrained memory={} datagram={} blockwise={}",
        size_of::<Memory<profiles::Constrained>>(),
        size_of::<App<profiles::Constrained, ()>>(),
        size_of::<App<profiles::Constrained, (), DEFAULT_ROUTES, true>>()
    );
}

/// Block-wise App may pay the assembled hold on top of Memory body pools.
/// Padding to `App`'s alignment stays well under 64 bytes.
const ASSEMBLED_HOLD_PAD: usize = 64;

// A deadline and lifecycle flag share each existing request row.
const OVERLOAD_BACKOFF_BUDGET: usize = 4 * 16;

// Four live requests now retain up to 256 URI-query bytes, eight lengths,
// and metadata each. Account explicitly for this bounded protocol state;
// the remaining overhead must still be smaller than an assembled body.
const RETAINED_QUERY_BUDGET: usize = 4 * (256 + 16 + 16);
// Four pending/completed headers and one borrowed-reply hold. The hold also
// retains an inline payload and endpoint; no assembled-body buffer is hidden here.
const RETAINED_RESPONSE_BUDGET: usize = 5 * coaptic::app::RESPONSE_OPTION_BYTES + 192;

// Exact cancellation retains a canonical request for each of the four Calls.
// Includes length/Option alignment; this is protocol metadata, not body pools.
const OBSERVE_REQUEST_BUDGET: usize = 4 * (coaptic::app::OBSERVE_REQUEST_BYTES + 16);

// Two 9-byte optional tags and If-None-Match per Call, with alignment.
const RETAINED_CONDITIONS_BUDGET: usize = 4 * 24;
// Four three-state Observe format values, including potential alignment.
const OBSERVE_FORMAT_BUDGET: usize = 4 * 8;

// Each route borrows one static discovery descriptor; descriptor contents stay
// caller-owned. Independent whole-App ceilings above remain unchanged.
const DISCOVERY_METADATA_BUDGET: usize = DEFAULT_ROUTES * size_of::<usize>();

// Complete-response retention adds one optional RX slot identity per Call.
// App also retains the deferred generation/deadline, retention flag and padding;
// zero deferred slots reserve no request/response header arrays.
const FULL_RESPONSE_STATE_BUDGET: usize =
    4 * size_of::<Option<coaptic::storage::SlotId>>() + 4 * size_of::<u64>();

#[cfg(feature = "oscore")]
const SECURITY_CONTEXT_BUDGET: usize = size_of::<Option<coaptic::oscore::SecurityContext>>();
#[cfg(not(feature = "oscore"))]
const SECURITY_CONTEXT_BUDGET: usize = 0;

fn assert_datagram_omits_assembled(
    datagram_app: usize,
    block_wise_app: usize,
    datagram_mem: usize,
    block_wise_mem: usize,
) {
    assert!(
        datagram_mem < block_wise_mem,
        "Memory body pools must add RAM ({datagram_mem} !< {block_wise_mem})"
    );
    assert!(
        datagram_app.saturating_sub(OBSERVE_REQUEST_BUDGET + OVERLOAD_BACKOFF_BUDGET)
            < block_wise_mem,
        "datagram App ({datagram_app}), excluding explicit cancellation/backoff metadata, must not include WithBodies Memory ({block_wise_mem})"
    );
    let overhead = datagram_app.saturating_sub(datagram_mem);
    assert!(
        overhead
            < RESPONSE_BODY
                + RETAINED_QUERY_BUDGET
                + OVERLOAD_BACKOFF_BUDGET
                + RETAINED_RESPONSE_BUDGET
                + OBSERVE_REQUEST_BUDGET
                + RETAINED_CONDITIONS_BUDGET
                + OBSERVE_FORMAT_BUDGET
                + DISCOVERY_METADATA_BUDGET
                + FULL_RESPONSE_STATE_BUDGET
                + SECURITY_CONTEXT_BUDGET,
        "datagram App must not carry an assembled body beyond its bounded query/response/cancellation/condition metadata (App {datagram_app}, Memory {datagram_mem}, overhead {overhead})"
    );
    let mem_delta = block_wise_mem - datagram_mem;
    let app_delta = block_wise_app - datagram_app;
    assert!(
        app_delta >= mem_delta + RESPONSE_BODY,
        "block-wise App must include assembled hold beyond Memory body pools (App Δ {app_delta}, Memory Δ {mem_delta})"
    );
    let extra = app_delta - mem_delta;
    assert!(
        extra <= RESPONSE_BODY + ASSEMBLED_HOLD_PAD,
        "assembled hold extra {extra} exceeds RESPONSE_BODY + pad"
    );
}

#[test]
fn datagram_app_does_not_include_body_pools() {
    type Datagram = App<profiles::Default, ()>;
    type BlockWise = App<profiles::Default, (), DEFAULT_ROUTES, true>;

    let datagram_app = size_of::<Datagram>();
    let block_wise_app = size_of::<BlockWise>();
    let datagram_mem = size_of::<Memory<profiles::Default>>();
    let block_wise_mem = size_of::<Memory<profiles::Default, WithBodies<profiles::Default>>>();

    assert_datagram_omits_assembled(datagram_app, block_wise_app, datagram_mem, block_wise_mem);
}

#[test]
fn constrained_datagram_app_omits_body_pools() {
    type Datagram = App<profiles::Constrained, ()>;
    type BlockWise = App<profiles::Constrained, (), DEFAULT_ROUTES, true>;

    let datagram_app = size_of::<Datagram>();
    let block_wise_app = size_of::<BlockWise>();
    let datagram_mem = size_of::<Memory<profiles::Constrained>>();
    let block_wise_mem =
        size_of::<Memory<profiles::Constrained, WithBodies<profiles::Constrained>>>();

    assert_datagram_omits_assembled(datagram_app, block_wise_app, datagram_mem, block_wise_mem);
}

#[test]
fn memory_layout_selects_store() {
    fn assert_store<P: MemoryLayout<B>, const B: bool>() {}
    assert_store::<profiles::Default, false>();
    assert_store::<profiles::Default, true>();
    assert_eq!(
        size_of::<<profiles::Default as MemoryLayout<false>>::Store>(),
        size_of::<Memory<profiles::Default>>()
    );
    assert_eq!(
        size_of::<<profiles::Default as MemoryLayout<true>>::Store>(),
        size_of::<Memory<profiles::Default, WithBodies<profiles::Default>>>()
    );
}

#[test]
fn response_is_not_a_4kib_copy() {
    let n = size_of::<Response<'static>>();
    assert!(
        n < 768,
        "Response must not own [u8;4096] (got {n}; ~520 with inline 128 + location slices)"
    );
}

/// `/.well-known/core` catalog is poll stack ([`LinkFormatScratch`]), not a
/// field of [`App`] / [`Response`]. Default N=8 is ~192 bytes, not 4096.
#[test]
fn well_known_core_scratch_is_not_4kib() {
    const CAP: usize = link_format_capacity::<DEFAULT_ROUTES>();
    const _: () = assert!(CAP == DEFAULT_ROUTES * LINK_FORMAT_PER_ROUTE);
    const _: () = assert!(CAP == 192);

    let n = size_of::<LinkFormatScratch<DEFAULT_ROUTES>>();
    assert!(n >= CAP, "scratch {n} must hold catalog capacity {CAP}");
    assert!(
        n < RESPONSE_BODY / 8,
        "N={DEFAULT_ROUTES} scratch {n} should be ~{CAP}, not RESPONSE_BODY={RESPONSE_BODY}"
    );

    let floor = size_of::<LinkFormatScratch<1>>();
    assert!(
        floor >= 128,
        "N=1 scratch {floor} must hold the 128-byte floor"
    );
    assert!(floor < 256, "N=1 scratch {floor} should be ~128, not 4KiB");

    let n16 = size_of::<LinkFormatScratch<16>>();
    assert!(n16 >= link_format_capacity::<16>());
    assert!(
        n16 < RESPONSE_BODY / 4,
        "N=16 scratch {n16} should be ~384, not 4KiB"
    );
}

#[test]
fn lazy_catalog_owner_preserves_the_full_scratch_layout() {
    fn check<const N: usize>() {
        let backing = (N * LINK_FORMAT_PER_ROUTE).max(128);
        let scratch = size_of::<LinkFormatScratch<N>>();
        let owner = size_of::<Option<LinkFormatScratch<N>>>();
        assert_eq!(scratch, backing + 1, "N={N}: full backing plus enum tag");
        assert_eq!(owner, scratch, "N={N}: lazy owner must not grow");
        assert_eq!(link_format_capacity::<N>(), backing.min(RESPONSE_BODY));
        println!("catalog routes={N} scratch={scratch} lazy_owner={owner}");
    }
    check::<0>();
    check::<1>();
    check::<5>();
    check::<6>();
    check::<8>();
    check::<16>();
    check::<256>();
}

#[test]
fn block_request_identity_sidecar_has_an_explicit_bound() {
    use coaptic::storage::BlockTransfer;
    let bytes = size_of::<BlockTransfer>();
    println!(
        "BlockTransfer sidecar: {bytes} bytes; request identity budget: {}",
        BlockTransfer::REQUEST_IDENTITY_BYTES
    );
    assert!(bytes <= BlockTransfer::REQUEST_IDENTITY_BYTES + 192);
}

#[cfg(feature = "oscore")]
#[test]
fn protected_recovery_reference_has_a_fixed_sidecar_budget() {
    let bytes = size_of::<Option<(coaptic::message::Token, coaptic::oscore::RequestRef)>>();
    println!("protected recovery reference: {bytes} bytes per body sidecar");
    assert!(bytes <= 24);
}

#[test]
fn observe_format_retention_has_a_small_explicit_bound() {
    assert!(size_of::<Option<Option<coaptic::message::ContentFormat>>>() <= 4);
}

#[cfg(feature = "oscore")]
#[test]
fn observe_and_download_security_bindings_remain_bounded() {
    let bytes = size_of::<coaptic::oscore::SecurityContext>();
    println!("SecurityContext with four registration/download pairs: {bytes} bytes");
    assert!(size_of::<Option<coaptic::oscore::RequestRef>>() <= 16);
    assert!(
        bytes <= 512,
        "pairwise context exceeded its explicit binding budget: {bytes}"
    );
}

#[test]
fn deferred_headers_are_reserved_only_by_explicit_slot_selection() {
    type Ordinary = App<profiles::Default, ()>;
    type Deferred = App<profiles::Default, (), DEFAULT_ROUTES, false, Memory<profiles::Default>, 1>;
    type OrdinaryBw = App<
        profiles::Default,
        (),
        DEFAULT_ROUTES,
        true,
        coaptic::app::AppStore<profiles::Default, true>,
    >;
    type DeferredBw = App<
        profiles::Default,
        (),
        DEFAULT_ROUTES,
        true,
        coaptic::app::AppStore<profiles::Default, true>,
        1,
    >;
    let added = size_of::<Deferred>() - size_of::<Ordinary>();
    assert!(added >= coaptic::app::RESPONSE_OPTION_BYTES);
    assert!(
        added < 1024,
        "one datagram deferred row adds {added} bytes (no blockwise snapshot)"
    );
    let added_bw = size_of::<DeferredBw>() - size_of::<OrdinaryBw>();
    assert!(added_bw >= 2 * coaptic::app::RESPONSE_OPTION_BYTES);
    assert!(
        added_bw < 2048,
        "one blockwise deferred row adds {added_bw} bytes"
    );
}

#[test]
fn small_device_association_capacity_has_independent_whole_app_ceilings() {
    type Small<const A: usize> = App<
        profiles::Constrained,
        (),
        4,
        false,
        coaptic::app::AppStore<profiles::Constrained, false>,
        0,
        1,
        4,
        A,
    >;
    type SmallBlock<const A: usize> = App<
        profiles::Constrained,
        (),
        4,
        true,
        coaptic::app::AppStore<profiles::Constrained, true>,
        0,
        1,
        4,
        A,
    >;
    println!(
        "small-device associations=0/1/2 datagram={}/{}/{} blockwise={}/{}/{} endpoint={} request={}",
        size_of::<Small<0>>(),
        size_of::<Small<1>>(),
        size_of::<Small<2>>(),
        size_of::<SmallBlock<0>>(),
        size_of::<SmallBlock<1>>(),
        size_of::<SmallBlock<2>>(),
        size_of::<coaptic::Endpoint>(),
        size_of::<coaptic::Request<'static>>()
    );
    assert!(size_of::<Small<1>>() <= 12 * 1024);
    assert!(size_of::<Small<2>>() <= 13 * 1024);
    assert!(size_of::<SmallBlock<1>>() <= 26 * 1024);
    assert!(size_of::<SmallBlock<2>>() <= 27 * 1024);
    assert_eq!(
        size_of::<Small<2>>() - size_of::<Small<1>>(),
        size_of::<SmallBlock<2>>() - size_of::<SmallBlock<1>>(),
        "another association adds no packet/body pools"
    );
}
