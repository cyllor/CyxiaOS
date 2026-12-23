// SPDX-License-Identifier: GPL-3.0-only
//! Composite shared-memory planes without running a GLES texture shader.
use super::{FrameMapping, RenderedFrame};
use crate::backend::render::{self, element::CosmicElement};
use crate::state::Common;
use smithay::{
    backend::{
        allocator::Fourcc,
        renderer::{
            Bind, Frame, ImportMem, ImportMemWl, Offscreen,
            damage::OutputDamageTracker,
            element::{Element, Id, Kind, RenderElement, UnderlyingStorage},
            glow::GlowRenderer,
            pixman::{PixmanError, PixmanFrame, PixmanRenderer, PixmanTexture},
            utils::{CommitCounter, DamageSet, OpaqueRegions},
        },
    },
    output::Output,
    reexports::pixman::Image,
    utils::{Buffer, Physical, Rectangle, Scale, Transform, user_data::UserDataMap},
};

use std::rc::Rc;

/// T12: per-element reasons the SHM/pixman fast path declined a frame and
/// which layers it omitted. Written to stderr (the V5 console) on distinct
/// scene shapes and outcome transitions, bounded so a run can never flood
/// the UART.
///
/// Hard reasons still fall back to the GLES frame; R_NOSTORE (a shader-only
/// layer with no sampleable storage, e.g. the COSMIC window shadow/border) is
/// skipped instead of rejecting the whole frame.
const R_FBEFF: u32 = 1 << 0;
const R_XFORM: u32 = 1 << 1;
const R_FRAC: u32 = 1 << 3;
const R_NOSTORE: u32 = 1 << 4;
const R_OTHERSTORE: u32 = 1 << 5;
const R_IMPORT: u32 = 1 << 6;
const REASON_BITS: [(&str, u32); 6] = [
    ("fbeff", R_FBEFF),
    ("xform", R_XFORM),
    ("frac", R_FRAC),
    ("nostore", R_NOSTORE),
    ("other", R_OTHERSTORE),
    ("import", R_IMPORT),
];
const MAX_DIAG_LINES: u32 = 160;

#[derive(Default)]
struct Diag {
    lines: u32,
    frames: u64,
    shm: u64,
    reject: u64,
    skipped: u64,
    printed_shm: bool,
    last_masks: Option<Vec<u32>>,
    reason_counts: [u64; 6],
    first_counts: [u64; 6],
}

impl Diag {
    fn emit(&mut self, text: &str) {
        if self.lines >= MAX_DIAG_LINES {
            return;
        }
        self.lines += 1;
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "CYXIA_SHM_V1 {text}");
    }

    fn totals(&self) -> String {
        let mut out = format!(
            "totals frames={} shm={} reject={} skipped={}",
            self.frames, self.shm, self.reject, self.skipped
        );
        for (index, (name, _)) in REASON_BITS.iter().enumerate() {
            out.push_str(&format!(" {}={}", name, self.reason_counts[index]));
        }
        out.push_str(" first");
        for (index, (name, _)) in REASON_BITS.iter().enumerate() {
            out.push_str(&format!(" {}={}", name, self.first_counts[index]));
        }
        out
    }

    fn reject(&mut self, reason: &str) {
        self.reject += 1;
        let totals = self.totals();
        self.emit(&format!(
            "frame={} outcome=reject reason={} {totals}",
            self.frames, reason
        ));
    }
}

fn reason_bit(mask: u32) -> usize {
    REASON_BITS
        .iter()
        .position(|(_, bit)| mask & *bit != 0)
        .unwrap_or(0)
}

/// A pending presentation holds a read-only reference until its last tile is accepted.
pub(super) struct ShmFramebuffer(Image<'static, 'static>);

impl ShmFramebuffer {
    pub(super) fn pixels(&self) -> &[u8] {
        // SAFETY: Pixman allocated and cleared this fixed-size packed native BGRA image.
        // Binding it for writing requires exclusive ownership through Rc::get_mut.
        unsafe {
            std::slice::from_raw_parts(self.0.data().cast(), self.0.stride() * self.0.height())
        }
    }
}

/// Keep the compositor's identity, damage and occlusion information with the imported pixels.
struct ShmPlane<'a> {
    element: &'a CosmicElement<GlowRenderer>,
    texture: PixmanTexture,
}

impl Element for ShmPlane<'_> {
    fn id(&self) -> &Id {
        self.element.id()
    }
    fn current_commit(&self) -> CommitCounter {
        self.element.current_commit()
    }
    fn src(&self) -> Rectangle<f64, Buffer> {
        self.element.src()
    }
    fn geometry(&self, scale: Scale<f64>) -> Rectangle<i32, Physical> {
        self.element.geometry(scale)
    }
    fn transform(&self) -> Transform {
        self.element.transform()
    }
    fn damage_since(
        &self,
        scale: Scale<f64>,
        commit: Option<CommitCounter>,
    ) -> DamageSet<i32, Physical> {
        self.element.damage_since(scale, commit)
    }
    fn opaque_regions(&self, scale: Scale<f64>) -> OpaqueRegions<i32, Physical> {
        self.element.opaque_regions(scale)
    }
    fn alpha(&self) -> f32 {
        self.element.alpha()
    }
    fn kind(&self) -> Kind {
        self.element.kind()
    }
}

impl RenderElement<PixmanRenderer> for ShmPlane<'_> {
    fn draw(
        &self,
        frame: &mut PixmanFrame<'_, '_>,
        src: Rectangle<f64, Buffer>,
        dst: Rectangle<i32, Physical>,
        damage: &[Rectangle<i32, Physical>],
        opaque: &[Rectangle<i32, Physical>],
        _: Option<&UserDataMap>,
    ) -> Result<(), PixmanError> {
        frame.render_texture_from_to(
            &self.texture,
            src,
            dst,
            damage,
            opaque,
            self.transform(),
            self.alpha(),
        )
    }
}

pub(super) struct ShmCompositor {
    renderer: PixmanRenderer,
    buffer: Rc<ShmFramebuffer>,
    damage_tracker: OutputDamageTracker,
    diag: Diag,
}

impl ShmCompositor {
    pub(super) fn new(size: (i32, i32)) -> Option<Self> {
        let mut renderer = PixmanRenderer::new().ok()?;
        let buffer = renderer.create_buffer(Fourcc::Argb8888, size.into()).ok()?;
        if buffer.stride() != usize::try_from(size.0).ok()?.checked_mul(4)? {
            return None;
        }
        let buffer = Rc::new(ShmFramebuffer(buffer));
        // Pixman and the native framebuffer both store scanlines top to bottom.
        let damage_tracker = OutputDamageTracker::new(size, 1.0, Transform::Normal);
        Some(Self {
            renderer,
            buffer,
            damage_tracker,
            diag: Diag::default(),
        })
    }

    pub(super) fn render(
        &mut self,
        gl: &mut GlowRenderer,
        common: &Common,
        output: &Output,
        age: usize,
    ) -> Option<RenderedFrame> {
        self.diag.frames += 1;
        if output.current_transform() != Transform::Flipped180
            || output.current_scale().fractional_scale() != 1.0
        {
            self.diag.reject("out_transform");
            return None;
        }
        let scene = match render::output_elements(
            None,
            gl,
            &common.shell,
            common.clock.now(),
            output,
            render::CursorMode::All,
            None,
            None,
        ) {
            Ok(scene) => scene,
            Err(_) => {
                self.diag.reject("scene_error");
                return None;
            }
        };
        let mut planes = Vec::with_capacity(scene.len());
        let mut masks = vec![0u32; scene.len()];
        let mut first_bad: Option<usize> = None;
        let mut skipped = 0u64;
        for (idx, element) in scene.iter().enumerate() {
            let src = element.src();
            let mut reasons = 0u32;
            if element.is_framebuffer_effect() {
                reasons |= R_FBEFF;
            }
            if element.transform() != Transform::Normal {
                reasons |= R_XFORM;
            }
            // T12: alpha is composited by PixmanFrame::render_texture_from_to
            // (solid mask + Operation::Over), so alpha != 1.0 is not a reason
            // to reject the frame.
            if src.loc.x.fract() != 0.0
                || src.loc.y.fract() != 0.0
                || src.size.w.fract() != 0.0
                || src.size.h.fract() != 0.0
            {
                reasons |= R_FRAC;
            }
            if reasons == 0 {
                match element.underlying_storage(gl) {
                    Some(UnderlyingStorage::Wayland(buffer)) => {
                        match self.renderer.import_shm_buffer(buffer, None, &[]) {
                            Ok(texture) => {
                                planes.push(ShmPlane { element, texture });
                                continue;
                            }
                            Err(_) => reasons |= R_IMPORT,
                        }
                    }
                    Some(UnderlyingStorage::Memory(buffer)) => {
                        match self
                            .renderer
                            .import_memory(buffer, buffer.format(), buffer.size(), false)
                        {
                            Ok(texture) => {
                                planes.push(ShmPlane { element, texture });
                                continue;
                            }
                            Err(_) => reasons |= R_IMPORT,
                        }
                    }
                    Some(_) => reasons |= R_OTHERSTORE,
                    None => {
                        // A GLES pixel-shader layer with no sampleable storage
                        // (COSMIC window shadow / border). T12 skips it on the
                        // SHM path instead of forcing the whole frame to GLES.
                        reasons |= R_NOSTORE;
                        skipped += 1;
                    }
                }
            }
            masks[idx] = reasons;
            if reasons != R_NOSTORE && first_bad.is_none() {
                first_bad = Some(idx);
            }
        }
        if let Some(bad) = first_bad {
            self.diag.reject += 1;
            for mask in &masks {
                let mut remaining = *mask;
                while remaining != 0 {
                    let bit = reason_bit(remaining);
                    self.diag.reason_counts[bit] += 1;
                    remaining &= !REASON_BITS[bit].1;
                }
            }
            let first = masks[bad];
            self.diag.first_counts[reason_bit(first)] += 1;
            if self.diag.last_masks.as_ref() != Some(&masks) {
                self.diag.last_masks = Some(masks.clone());
                let tokens: Vec<String> = masks
                    .iter()
                    .map(|mask| {
                        if *mask == 0 {
                            "ok".to_string()
                        } else {
                            format!("0x{:x}", mask)
                        }
                    })
                    .collect();
                let totals = self.diag.totals();
                self.diag.emit(&format!(
                    "frame={} outcome=reject reason=scene n={} masks=[{}] {totals}",
                    self.diag.frames,
                    scene.len(),
                    tokens.join(",")
                ));
                let element = &scene[bad];
                let src = element.src();
                let geo = element.geometry(1.0.into());
                self.diag.emit(&format!(
                    "frame={} first_element={} mask=0x{:x} alpha={:.4} geo={},{} {}x{} src={:.3},{:.3} {:.3}x{:.3} xform={:?} fbeff={} kind={:?}",
                    self.diag.frames,
                    bad,
                    first,
                    element.alpha(),
                    geo.loc.x,
                    geo.loc.y,
                    geo.size.w,
                    geo.size.h,
                    src.loc.x,
                    src.loc.y,
                    src.size.w,
                    src.size.h,
                    element.transform(),
                    element.is_framebuffer_effect(),
                    element.kind()
                ));
            }
            return None;
        }
        let mut framebuffer = match Rc::get_mut(&mut self.buffer) {
            Some(inner) => match self.renderer.bind(&mut inner.0) {
                Ok(framebuffer) => framebuffer,
                Err(_) => {
                    self.diag.reject("bind");
                    return None;
                }
            },
            None => {
                self.diag.reject("buffer_busy");
                return None;
            }
        };
        let result = match self.damage_tracker.render_output(
            &mut self.renderer,
            &mut framebuffer,
            age,
            &planes,
            render::CLEAR_COLOR,
        ) {
            Ok(result) => result,
            Err(_) => {
                self.diag.reject("render_output");
                return None;
            }
        };
        if result.sync.wait().is_err() {
            self.diag.reject("sync");
            return None;
        }
        let damage = result.damage.cloned().unwrap_or_default();
        drop(framebuffer);
        let mapping = (!damage.is_empty()).then(|| FrameMapping::Shm(Rc::clone(&self.buffer)));
        self.diag.shm += 1;
        self.diag.skipped += skipped;
        let changed = self.diag.last_masks.as_ref() != Some(&masks);
        if !self.diag.printed_shm || changed {
            self.diag.printed_shm = true;
            self.diag.last_masks = Some(masks.clone());
            let tokens: Vec<String> = masks
                .iter()
                .map(|mask| {
                    if *mask == 0 {
                        "ok".to_string()
                    } else {
                        format!("0x{:x}", mask)
                    }
                })
                .collect();
            let totals = self.diag.totals();
            self.diag.emit(&format!(
                "frame={} outcome=shm n={} drawn={} skipped={} age={} damaged={} masks=[{}] {totals}",
                self.diag.frames,
                scene.len(),
                planes.len(),
                skipped,
                age,
                damage.len(),
                tokens.join(",")
            ));
        }
        Some(RenderedFrame {
            mapping,
            damage,
            states: result.states,
        })
    }
}
