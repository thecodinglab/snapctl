//! A scan job (protocol §9).
//!
//! 1. Validate the settings and build the first task: nothing is sent for bad
//!    settings.
//! 2. `GET hardware-status`. A locked scanner whose selected host is someone
//!    else is busy, and nothing else is sent. (This is a heuristic: bytes
//!    24..39 name the selected host, not the lock holder, protocol §5.2; a
//!    lock with this host selected may be our own leftover, so the lock
//!    request decides.)
//! 3. `lock` 1 (protocol §8). Refused with 0x0999 while another host (or none)
//!    is selected: `Error::NotSelected` (protocol §8.2). A lost reply is
//!    followed by `unlock`.
//! 4. First batch: `GET device-info` (its failure is only logged).
//! 5. `task register`, then `begin`. A `begin` that may have reached the
//!    scanner (also one answered with a sense) obliges the job-end cleanup.
//! 6. The page loop (protocol §9.2), described at `Job::page_loop`.
//! 7. With `continue_batches`: wait for the next batch on the panel (protocol
//!    §9.3), described at `Job::between_batches`.
//! 8. Cleanup, on every path out of the job (protocol §9.4, §9.5): if `begin`
//!    may have started the job, a host cancel sends `cancel` and `notify`
//!    0xF010 (pages + 1), an error `notify` 0xFFFF (pages); then `images
//!    delete` 1..2000 and `end`. Always `unlock` 1. Every step is tried; the
//!    job's own error wins over cleanup errors, which are logged.
//!
//! Pages go to a callback as they arrive. The job's lock lives in one stack
//! frame, and its cleanup also runs when the callback fails or panics.

use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::api::Session;
use crate::api::device::DeviceInfoQuery;
use crate::api::lock::{FunctionType, lock_or_release};
use crate::api::scan::LAST_IMAGE_BLOCK;
use crate::error::{Delivery, Error, Result};
use crate::protocol::page::PageMeta;
use crate::protocol::sense::{Detected, ErrorCode, SenseKind};
use crate::protocol::task::{BatchState, Feed, ScanSettings, build_task};
use crate::types::{LocalId, ScanMode, Side};

/// `images/info` replies in a row that deliver nothing and don't end the scan
/// before the job gives up.
pub const MAX_IDLE_REPLIES: u32 = 60;

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub settings: ScanSettings,
    /// A profile ID for `begin`'s `other_info`.
    pub prof_id: Option<String>,
    /// Wait for more batches after the hopper ran empty (protocol §9.3).
    pub continue_batches: bool,
    /// The wait between idle `images/info` replies and between
    /// hardware-status polls (protocol §9.3: 1 s).
    pub poll_interval: Duration,
}

impl ScanOptions {
    pub fn new(settings: ScanSettings) -> Self {
        ScanOptions {
            settings,
            prof_id: None,
            continue_batches: false,
            poll_interval: Duration::from_secs(1),
        }
    }
}

/// One delivered side.
#[derive(Clone, Debug, PartialEq)]
pub struct Page {
    pub batch: u32,
    /// The `image_block_num` it was fetched from.
    pub block: u32,
    pub side: Side,
    /// The feed of its batch (the panel can switch it between batches).
    pub feed: Feed,
    pub meta: PageMeta,
    pub jpeg: Vec<u8>,
}

/// How a job ended, errors aside.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobEnd {
    Finished,
    /// Cancelled on the host (Ctrl-C).
    HostCancel,
    /// Cancelled on the scanner's panel.
    PanelCancel,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct JobSummary {
    pub batches: u32,
    pub pages: u32,
    pub end: JobEnd,
}

impl JobSummary {
    pub fn cancelled(&self) -> bool {
        self.end != JobEnd::Finished
    }
}

/// Runs a scan job in `session`, handing every page to `on_page`. A host
/// cancel (the client's token) ends the job with `end: HostCancel` and the
/// pages delivered so far.
pub fn scan(
    session: &Session<'_>,
    opts: &ScanOptions,
    on_page: &mut dyn FnMut(Page) -> Result<()>,
) -> Result<JobSummary> {
    let client = session.client();
    let us = *client.local_id();
    opts.settings.validate()?;
    let first_task = build_task(&opts.settings, &BatchState::first())?;
    let not_started = JobSummary {
        batches: 0,
        pages: 0,
        end: JobEnd::HostCancel,
    };

    let hw = match session.hardware_status() {
        Ok(hw) => hw,
        Err(Error::Cancelled) => return Ok(not_started),
        Err(e) => return Err(e),
    };
    if hw.locked() && hw.selected() != Some(us) {
        return Err(Error::Busy);
    }
    if client.cancel().is_cancelled() {
        return Ok(not_started);
    }
    if let Err(e) = lock_or_release(session, FunctionType::Scan) {
        return Err(not_selected(e, hw.selected(), &us));
    }

    let mut job = Job {
        session,
        opts,
        cleanup: Cleanup {
            session,
            began: false,
            pages: 0,
            done: false,
        },
        batches: 0,
        block: 1,
        feed: opts.settings.feed,
    };
    let outcome = job.run(first_task, on_page);
    let cleanup = job.cleanup.run(outcome.as_ref().ok().copied());
    let end = outcome?;
    cleanup?;
    Ok(JobSummary {
        batches: job.batches,
        pages: job.cleanup.pages,
        end,
    })
}

/// A scan lock refused with 0x0999 while the selected host isn't us.
fn not_selected(e: Error, selected: Option<LocalId>, us: &LocalId) -> Error {
    match e.api() {
        Some(api) if api.is_device_code(ErrorCode::NOT_PERMITTED) && selected != Some(*us) => {
            Error::NotSelected { selected }
        }
        _ => e,
    }
}

/// The end-of-job requests (step 8 of the module docs), run once: by
/// [`scan`], or on drop if the job was left early (a panic).
struct Cleanup<'s, 'c> {
    session: &'s Session<'c>,
    /// `begin` may have started the job.
    began: bool,
    /// Pages handed to the callback.
    pages: u32,
    done: bool,
}

impl Cleanup<'_, '_> {
    /// `end` is how the job ended; `None` for an error.
    fn run(&mut self, end: Option<JobEnd>) -> Result<()> {
        self.done = true;
        let s = self.session;
        let mut first: Option<Error> = None;
        let mut step = |what: &str, r: Result<()>| {
            if let Err(e) = r {
                tracing::warn!("scan cleanup, {what}: {e}");
                first.get_or_insert(e);
            }
        };
        if self.began {
            match end {
                Some(JobEnd::HostCancel) => {
                    step("cancel", s.cancel_scan());
                    step(
                        "notify",
                        s.notify(ErrorCode::CANCEL_PRESSED, self.pages + 1),
                    );
                }
                None => step("notify", s.notify(ErrorCode::FATAL_OTHER, self.pages)),
                Some(JobEnd::Finished | JobEnd::PanelCancel) => {}
            }
            step("images delete", s.delete_images(1, LAST_IMAGE_BLOCK));
            step("end", s.end());
        }
        step("unlock", s.unlock(FunctionType::Scan));
        first.map_or(Ok(()), Err)
    }
}

impl Drop for Cleanup<'_, '_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.run(None);
        }
    }
}

/// What the panel asked for between batches.
enum BetweenBatches {
    /// Another batch, with this per-batch state.
    Next(BatchState),
    End(JobEnd),
}

/// A foreground request cancelled by the host ends the job like a cancel.
fn or_host_cancel<T>(r: Result<T>) -> Result<std::result::Result<T, JobEnd>> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(Error::Cancelled) => Ok(Err(JobEnd::HostCancel)),
        Err(e) => Err(e),
    }
}

struct Job<'s, 'c> {
    session: &'s Session<'c>,
    opts: &'s ScanOptions,
    cleanup: Cleanup<'s, 'c>,
    batches: u32,
    /// The next `image_block_num`. One cursor for the whole job: a later
    /// batch continues the numbering.
    block: u32,
    /// The current batch's feed: the settings' feed until the panel switches
    /// it between batches.
    feed: Feed,
}

impl Job<'_, '_> {
    fn cancelled(&self) -> bool {
        self.session.client().cancel().is_cancelled()
    }

    fn run(
        &mut self,
        first_task: Value,
        on_page: &mut dyn FnMut(Page) -> Result<()>,
    ) -> Result<JobEnd> {
        let session = self.session;
        let mut task = first_task;
        loop {
            self.batches += 1;
            if self.batches == 1 {
                match session.device_info(&DeviceInfoQuery::before_scan()) {
                    Ok(_) | Err(Error::Cancelled) => {}
                    Err(e) => tracing::warn!("device-info before the scan: {e}"),
                }
            }
            if self.cancelled() {
                return Ok(JobEnd::HostCancel);
            }
            session.register_task(&task)?;
            if self.cancelled() {
                return Ok(JobEnd::HostCancel);
            }
            let detected = session.begin(
                self.opts.prof_id.as_deref(),
                self.opts.settings.manual_combine,
            );
            self.cleanup.began |= match &detected {
                Ok(_) => true,
                Err(e) => e.delivery() == Delivery::Unknown,
            };
            detected?.into_result()?;
            match self.page_loop(on_page)? {
                JobEnd::Finished => {}
                end => return Ok(end),
            }
            if !self.opts.continue_batches {
                return Ok(JobEnd::Finished);
            }
            match self.between_batches()? {
                BetweenBatches::Next(state) => {
                    let settings = ScanSettings {
                        feed: self.feed,
                        ..self.opts.settings.clone()
                    };
                    task = build_task(&settings, &state)?;
                }
                BetweenBatches::End(end) => return Ok(end),
            }
        }
    }

    /// Protocol §9.2: ask `images/info` for the current block and handle every
    /// entry of the reply:
    ///
    /// - a sense in `detected` is the job's error, except a hopper-empty sense
    ///   on the end-of-scan entry, which just ends the batch (no image);
    /// - an entry without a `front`/`back` source carries no image;
    /// - a side flagged blank is skipped (the job-end delete frees it);
    /// - `data_size` 0: no image yet;
    /// - every other side is fetched, the duplex back from block N+1 if the
    ///   reply's metadata has a front (also a skipped one), else from N. A
    ///   refused or empty fetch of the end-of-scan side ends the batch with a
    ///   warning; any other failure is an error.
    ///
    /// The block is consumed (advanced by 1 simplex, 2 duplex) when a side was
    /// fetched, skipped as blank, or is an image-less end. `end_of_scan` on any
    /// entry ends the batch, after the whole reply. A reply that consumes
    /// nothing is idle; [`MAX_IDLE_REPLIES`] in a row are an error.
    fn page_loop(&mut self, on_page: &mut dyn FnMut(Page) -> Result<()>) -> Result<JobEnd> {
        let session = self.session;
        let mode = self.opts.settings.scan_mode();
        let mut idle = 0u32;
        loop {
            if self.cancelled() {
                return Ok(JobEnd::HostCancel);
            }
            if self.block > LAST_IMAGE_BLOCK {
                // The job-end delete frees blocks up to LAST_IMAGE_BLOCK only.
                return Err(Error::Unexpected(format!(
                    "no end of scan after {LAST_IMAGE_BLOCK} image blocks"
                )));
            }
            let info = match or_host_cancel(session.images_info(mode, self.block))? {
                Ok(info) => info,
                Err(end) => return Ok(end),
            };
            let mut consumed = false;
            for meta in &info.metadata {
                tracing::debug!("images/info block {}: {}", self.block, meta.summary());
                let end = meta.is_end_of_scan();
                match meta.detected()? {
                    Some(Detected::Sense(s)) if end && s.kind() == SenseKind::HopperEmpty => {
                        tracing::debug!("block {}: end of scan, hopper empty", self.block);
                        consumed = true;
                        continue;
                    }
                    Some(d) => d.into_result()?,
                    None => {}
                }
                let Ok(side) = meta.source() else {
                    tracing::debug!("block {}: an entry without a side", self.block);
                    consumed |= end;
                    continue;
                };
                if meta.side_conflict() {
                    tracing::warn!(
                        "block {}: address.source says {} but image_info.is_front disagrees; \
                         going by address.source",
                        self.block,
                        side.as_str()
                    );
                }
                if meta.is_multifeed() {
                    tracing::warn!("block {}: the scanner reports a multifeed", self.block);
                }
                if meta.blank_page_detection() == Some(1) {
                    tracing::debug!("block {}: blank {} skipped", self.block, side.as_str());
                    consumed = true;
                    continue;
                }
                if meta.data_size() == Some(0) {
                    consumed |= end;
                    continue;
                }
                consumed = true;
                let block = match (mode, side) {
                    (ScanMode::Duplex, Side::Back) if info.side(Side::Front).is_some() => {
                        self.block + 1
                    }
                    _ => self.block,
                };
                if let Some(announced) = meta.uri_block()
                    && announced != block
                {
                    tracing::warn!(
                        "block {}: the {} side's uri names image_block_num {announced}; \
                         fetching {block}",
                        self.block,
                        side.as_str()
                    );
                }
                let jpeg = match session.image(block) {
                    Ok(data) if data.is_empty() && end => {
                        tracing::warn!("block {block}: the end-of-scan side has no image data");
                        continue;
                    }
                    Ok(data) => data,
                    Err(Error::Cancelled) => return Ok(JobEnd::HostCancel),
                    Err(e) if end && e.delivery() == Delivery::Refused => {
                        tracing::warn!("block {block}: no image for the end-of-scan side ({e})");
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                on_page(Page {
                    batch: self.batches,
                    block,
                    side,
                    feed: self.feed,
                    meta: meta.clone(),
                    jpeg,
                })?;
                self.cleanup.pages += 1;
            }
            if consumed {
                self.block += mode.block_step();
                idle = 0;
            }
            if info.end_of_scan() {
                return Ok(JobEnd::Finished);
            }
            if !consumed {
                idle += 1;
                if idle > MAX_IDLE_REPLIES {
                    return Err(Error::Timeout(format!(
                        "no image for block {} after {idle} replies",
                        self.block
                    )));
                }
                self.session
                    .client()
                    .cancel()
                    .sleep(self.opts.poll_interval);
            }
        }
    }

    /// Protocol §9.3: polls `hardware-status` every `poll_interval` until the
    /// panel asks for the next batch (scan button, or paper in manual feed),
    /// ends the scan (end-scan or cancel), or the host cancels. A feed switch on
    /// the panel (byte 14: 0x10 manual, 0x20 continuous) applies to the next
    /// batch; byte 21 0x02 turns multifeed detection off for it.
    fn between_batches(&mut self) -> Result<BetweenBatches> {
        let session = self.session;
        let cancel = session.client().cancel();
        loop {
            if !cancel.sleep(self.opts.poll_interval) {
                return Ok(BetweenBatches::End(JobEnd::HostCancel));
            }
            let f = match or_host_cancel(session.hardware_status())? {
                Ok(hw) => hw.flags(),
                Err(end) => return Ok(BetweenBatches::End(end)),
            };
            if f.end_scan_pressed {
                return Ok(BetweenBatches::End(JobEnd::Finished));
            }
            if f.cancel_pressed {
                return Ok(BetweenBatches::End(JobEnd::PanelCancel));
            }
            let feed = if f.manual_feed {
                Feed::Manual
            } else if f.continuous {
                Feed::Continuous
            } else {
                self.feed
            };
            if feed != self.feed {
                tracing::debug!("the panel switched the feed: {:?} -> {feed:?}", self.feed);
                self.feed = feed;
            }
            if f.scan_button || (self.feed == Feed::Manual && !f.hopper_empty) {
                return Ok(BetweenBatches::Next(BatchState {
                    multifeed_detection: !f.multifeed_detection_off,
                    ..BatchState::continuation()
                }));
            }
        }
    }
}
