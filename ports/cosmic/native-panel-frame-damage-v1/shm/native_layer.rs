// SPDX-License-Identifier: GPL-3.0-only
use super::render::PanelRenderElement;
use cctk::wayland_client::Proxy;
use cctk::wayland_client::protocol::{wl_shm, wl_surface::WlSurface};
use sctk::shm::slot::{Buffer, SlotPool};
use smithay::{
    backend::{
        allocator::Fourcc,
        renderer::{
            damage::OutputDamageTracker,
            element::{Element, RenderElement, UnderlyingStorage},
            gles::GlesRenderer,
        },
    },
    reexports::wayland_server::protocol::wl_shm::Format,
    utils::{Physical, Rectangle, Size, Transform},
    wayland::shm::with_buffer_contents,
};

#[derive(Debug, Default)]
pub(crate) struct ShmLayer {
    tracker: Option<(Size<i32, Physical>, OutputDamageTracker)>,
    buffers: Vec<Buffer>,
    source_row: Vec<u8>,
    direct: bool,
}

impl ShmLayer {
    pub(crate) fn reset(&mut self) -> bool {
        self.tracker = None;
        std::mem::take(&mut self.direct)
    }

    pub(crate) fn present(
        &mut self,
        pool: &mut SlotPool,
        renderer: &mut GlesRenderer,
        elements: &[PanelRenderElement],
        size: Size<i32, Physical>,
        scale: f64,
        surface: &WlSurface,
    ) -> Option<()> {
        if surface.version() < 4 || scale != 1.0 || size.w <= 0 || size.h <= 0 {
            return None;
        }
        let stride = size.w.checked_mul(4)?;
        if self.tracker.as_ref().map(|t| t.0) != Some(size) {
            self.buffers.clear();
            self.tracker = Some((size, OutputDamageTracker::new(size, 1.0, Transform::Normal)));
        }
        let (_, tracker) = self.tracker.as_mut()?;
        let (damage, _) = tracker
            .damage_output(usize::from(self.direct), elements)
            .ok()?;
        let Some(damage) = damage else {
            return Some(());
        };
        let slot = if let Some(i) = self.buffers.iter().position(|b| b.canvas(pool).is_some()) {
            &self.buffers[i]
        } else {
            if self.buffers.len() >= 2 {
                return None;
            }
            let (b, _) = pool
                .create_buffer(size.w, size.h, stride, wl_shm::Format::Argb8888)
                .ok()?;
            self.buffers.push(b);
            self.buffers.last()?
        };
        let canvas = slot.canvas(pool)?;
        canvas.fill(0);
        let screen = Rectangle::from_size(size);
        for element in elements.iter().rev() {
            let dst = element.geometry(1.0.into());
            let Some(clip) = screen.intersection(dst) else {
                continue;
            };
            let src = element.src();
            let (transform, alpha) = match element {
                PanelRenderElement::Iced(e) => (e.transform(), e.alpha()),
                PanelRenderElement::Wayland(e) => (e.transform(), e.alpha()),
                PanelRenderElement::Crop(e) => (e.transform(), e.alpha()),
            };
            if transform != Transform::Normal
                || alpha != 1.0
                || src.loc.x.fract() != 0.
                || src.loc.y.fract() != 0.
                || src.size.w != f64::from(dst.size.w)
                || src.size.h != f64::from(dst.size.h)
            {
                return None;
            }
            let sx = (src.loc.x as i32).checked_add(clip.loc.x.checked_sub(dst.loc.x)?)?;
            let sy = (src.loc.y as i32).checked_add(clip.loc.y.checked_sub(dst.loc.y)?)?;
            let mut draw = |ptr: *const u8,
                            len: usize,
                            offset: i32,
                            pitch: i32,
                            w: i32,
                            h: i32,
                            format: Fourcc| {
                if sx < 0
                    || sy < 0
                    || sx.checked_add(clip.size.w)? > w
                    || sy.checked_add(clip.size.h)? > h
                    || pitch < w.checked_mul(4)?
                {
                    return None;
                }
                let swizzle = matches!(format, Fourcc::Abgr8888 | Fourcc::Xbgr8888);
                let opaque = matches!(format, Fourcc::Xbgr8888 | Fourcc::Xrgb8888);
                if !swizzle && !matches!(format, Fourcc::Argb8888 | Fourcc::Xrgb8888) {
                    return None;
                }
                let pitch = usize::try_from(pitch).ok()?;
                let offset = usize::try_from(offset)
                    .ok()?
                    .checked_add((sy as usize).checked_mul(pitch)?)?
                    .checked_add(sx as usize * 4)?;
                let bytes = clip.size.w as usize * 4;
                let rows = clip.size.h as usize;
                if offset
                    .checked_add((rows - 1).checked_mul(pitch)?)?
                    .checked_add(bytes)?
                    > len
                {
                    return None;
                }
                self.source_row.resize(bytes, 0);
                for y in 0..rows {
                    // Copy the validated client row while Smithay guards its mapping.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            ptr.add(offset + y * pitch),
                            self.source_row.as_mut_ptr(),
                            bytes,
                        );
                    }
                    let pos = (clip.loc.y as usize + y) * stride as usize + clip.loc.x as usize * 4;
                    for (s, d) in self
                        .source_row
                        .chunks_exact(4)
                        .zip(canvas[pos..pos + bytes].chunks_exact_mut(4))
                    {
                        let a = if opaque { 255 } else { s[3] };
                        if a == 0 {
                            continue;
                        }
                        let fg = if swizzle {
                            [s[2], s[1], s[0], a]
                        } else {
                            [s[0], s[1], s[2], a]
                        };
                        if a == 255 || d[3] == 0 {
                            d.copy_from_slice(&fg);
                            continue;
                        }
                        let inverse = 255 - u16::from(a);
                        for (dest, src) in d.iter_mut().zip(fg) {
                            let product = u16::from(*dest) * inverse + 128;
                            *dest = src.saturating_add(((product + (product >> 8)) >> 8) as u8);
                        }
                    }
                }
                Some(())
            };
            match element.underlying_storage(renderer)? {
                UnderlyingStorage::Wayland(b) => with_buffer_contents(b, |ptr, len, d| {
                    let format = match d.format {
                        Format::Argb8888 => Fourcc::Argb8888,
                        Format::Xrgb8888 => Fourcc::Xrgb8888,
                        Format::Abgr8888 => Fourcc::Abgr8888,
                        Format::Xbgr8888 => Fourcc::Xbgr8888,
                        _ => return None,
                    };
                    draw(ptr, len, d.offset, d.stride, d.width, d.height, format)
                })
                .ok()??,
                UnderlyingStorage::Memory(b) => draw(
                    b.as_ptr(),
                    b.len(),
                    0,
                    b.stride(),
                    b.size().w,
                    b.size().h,
                    b.format(),
                )?,
            }
        }
        slot.attach_to(surface).ok()?;
        for rect in damage {
            surface.damage_buffer(rect.loc.x, rect.loc.y, rect.size.w, rect.size.h);
        }
        self.direct = true;
        Some(())
    }
}
