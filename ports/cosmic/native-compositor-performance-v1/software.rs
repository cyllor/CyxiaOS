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
        })
    }

    pub(super) fn render(
        &mut self,
        gl: &mut GlowRenderer,
        common: &Common,
        output: &Output,
        age: usize,
    ) -> Option<RenderedFrame> {
        if output.current_transform() != Transform::Flipped180
            || output.current_scale().fractional_scale() != 1.0
        {
            return None;
        }
        let scene = render::output_elements(
            None,
            gl,
            &common.shell,
            common.clock.now(),
            output,
            render::CursorMode::All,
            None,
            None,
        )
        .ok()?;
        let mut planes = Vec::with_capacity(scene.len());
        for element in &scene {
            let src = element.src();
            // Pixman's transform uses integer source rectangles. Preserve the GLES path
            // for fractional crops and custom scene effects. Both samplers use bilinear filtering.
            if element.is_framebuffer_effect()
                || element.transform() != Transform::Normal
                || element.alpha() != 1.0
                || src.loc.x.fract() != 0.0
                || src.loc.y.fract() != 0.0
                || src.size.w.fract() != 0.0
                || src.size.h.fract() != 0.0
            {
                return None;
            }
            let texture = match element.underlying_storage(gl)? {
                UnderlyingStorage::Wayland(buffer) => {
                    self.renderer.import_shm_buffer(buffer, None, &[]).ok()?
                }
                UnderlyingStorage::Memory(buffer) => self
                    .renderer
                    .import_memory(buffer, buffer.format(), buffer.size(), false)
                    .ok()?,
                _ => return None,
            };
            planes.push(ShmPlane { element, texture });
        }
        let mut framebuffer = self
            .renderer
            .bind(&mut Rc::get_mut(&mut self.buffer)?.0)
            .ok()?;
        let result = self
            .damage_tracker
            .render_output(
                &mut self.renderer,
                &mut framebuffer,
                age,
                &planes,
                render::CLEAR_COLOR,
            )
            .ok()?;
        result.sync.wait().ok()?;
        let damage = result.damage.cloned().unwrap_or_default();
        drop(framebuffer);
        let mapping = (!damage.is_empty()).then(|| FrameMapping::Shm(Rc::clone(&self.buffer)));
        Some(RenderedFrame {
            mapping,
            damage,
            states: result.states,
        })
    }
}
