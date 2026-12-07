// SPDX-License-Identifier: GPL-3.0-only
//! Relay unscaled SHM popups through release-tracked slots on the outer connection.
use cctk::wayland_client::{
    Proxy,
    protocol::{wl_shm, wl_surface::WlSurface},
};
use sctk::shm::slot::{Buffer, SlotPool};
use smithay::{
    backend::renderer::{
        element::Id,
        utils::{CommitCounter, RendererSurfaceStateUserData},
    },
    reexports::wayland_server::protocol::{wl_shm::Format, wl_surface::WlSurface as InnerSurface},
    utils::{Physical, Size, Transform},
    wayland::{
        alpha_modifier::AlphaModifierSurfaceCachedState,
        compositor::{get_children, with_states},
        shm::with_buffer_contents,
    },
};

#[derive(Debug, Default)]
pub(crate) struct ShmPopup {
    buffers: Vec<Buffer>,
    presented: Option<(Id, CommitCounter)>,
    transparent: bool,
    layout: Option<(Size<i32, Physical>, i32, wl_shm::Format)>,
}

impl ShmPopup {
    pub(crate) fn reset(&mut self) -> bool {
        let transparent = std::mem::take(&mut self.transparent);
        self.presented.take().is_some() || transparent
    }

    fn configure(
        &mut self,
        size: Size<i32, Physical>,
        content_height: i32,
        format: wl_shm::Format,
    ) {
        let layout = (size, content_height, format);
        if self.layout != Some(layout) {
            self.buffers.clear();
            self.reset();
            self.layout = Some(layout);
        }
    }

    fn writable_slot(&mut self, pool: &mut SlotPool) -> Option<&Buffer> {
        if let Some(i) = self.buffers.iter().position(|buffer| buffer.canvas(pool).is_some()) {
            return Some(&self.buffers[i]);
        }
        if self.buffers.len() == 2 {
            return None;
        }
        let (size, _, format) = self.layout?;
        let (buffer, _) =
            pool.create_buffer(size.w, size.h, size.w.checked_mul(4)?, format).ok()?;
        self.buffers.push(buffer);
        self.buffers.last()
    }

    fn present_empty(
        &mut self,
        pool: &mut SlotPool,
        size: Size<i32, Physical>,
        surface: &WlSurface,
    ) -> Option<()> {
        self.configure(size, 0, wl_shm::Format::Argb8888);
        if !self.transparent {
            let slot = self.writable_slot(pool)?;
            slot.canvas(pool)?.fill(0);
            slot.attach_to(surface).ok()?;
            surface.damage_buffer(0, 0, size.w, size.h);
            self.transparent = true;
        }
        Some(())
    }

    pub(crate) fn present(
        &mut self,
        pool: &mut SlotPool,
        inner: &InnerSurface,
        size: Size<i32, Physical>,
        surface: &WlSurface,
    ) -> Option<()> {
        if surface.version() < 4 || size.w <= 0 || size.h <= 0 {
            return None;
        }
        if !get_children(inner).is_empty() {
            return None;
        }
        // Inspect committed state before building GLES elements: building even one
        // WaylandSurfaceRenderElement imports the entire buffer into Mesa.
        with_states(inner, |states| {
            if states
                .cached_state
                .get::<AlphaModifierSurfaceCachedState>()
                .current()
                .multiplier_f32()
                .unwrap_or(1.0)
                != 1.0
            {
                return None;
            }
            // Before the applet attaches its first buffer, or after a detach,
            // its childless surface is transparent. Keep the normal outer
            // commit and frame callbacks while the applet prepares its content.
            let Some(data) = states.data_map.get::<RendererSurfaceStateUserData>() else {
                return self.present_empty(pool, size, surface);
            };
            let state = data.lock().ok()?;
            let Some(source) = state.buffer() else {
                return self.present_empty(pool, size, surface);
            };
            let view = state.view()?;
            let dims = state.buffer_size()?;
            if state.buffer_scale() != 1
                || state.buffer_transform() != Transform::Normal
                || dims.w != size.w
                || dims.h <= 0
                || dims.h > size.h
                || view.dst != dims
                || view.offset.x != 0
                || view.offset.y != 0
                || view.src.loc.x != 0.0
                || view.src.loc.y != 0.0
                || view.src.size != dims.to_f64()
            {
                return None;
            }
            let surface_id = Id::from_wayland_resource(inner);
            with_buffer_contents(source, |ptr, len, data| {
                let format = match data.format {
                    Format::Argb8888 => wl_shm::Format::Argb8888,
                    Format::Xrgb8888 if dims.h == size.h => wl_shm::Format::Xrgb8888,
                    _ => return None,
                };
                let row = usize::try_from(size.w.checked_mul(4)?).ok()?;
                let rows = usize::try_from(dims.h).ok()?;
                let offset = usize::try_from(data.offset).ok()?;
                let stride = usize::try_from(data.stride).ok()?;
                if data.width != size.w
                    || data.height != dims.h
                    || stride < row
                    || offset.checked_add((rows - 1).checked_mul(stride)?)?.checked_add(row)? > len
                {
                    return None;
                }
                self.configure(size, dims.h, format);
                let previous =
                    self.presented.as_ref().filter(|(id, _)| id == &surface_id).map(|(_, c)| *c);
                let damage = state.damage_since(previous);
                if previous.is_none() || !damage.is_empty() {
                    let slot = self.writable_slot(pool)?;
                    let canvas = slot.canvas(pool)?;
                    let (destination, padding) =
                        canvas.split_at_mut_checked(row.checked_mul(rows)?)?;
                    // EGL may round the configured height up on resize. The exposed
                    // rows below the applet must be transparent on every reused slot.
                    padding.fill(0);
                    // The complete source span is checked above and Smithay guards the
                    // mapping for this callback. Only the released local slot is writable.
                    unsafe {
                        if row == stride {
                            std::ptr::copy_nonoverlapping(
                                ptr.add(offset),
                                destination.as_mut_ptr(),
                                destination.len(),
                            );
                        } else {
                            for (y, dest) in destination.chunks_exact_mut(row).enumerate() {
                                std::ptr::copy_nonoverlapping(
                                    ptr.add(offset + y * stride),
                                    dest.as_mut_ptr(),
                                    row,
                                );
                            }
                        }
                    }
                    slot.attach_to(surface).ok()?;
                    if previous.is_none() {
                        surface.damage_buffer(0, 0, size.w, size.h);
                    } else {
                        for rect in damage {
                            surface.damage_buffer(rect.loc.x, rect.loc.y, rect.size.w, rect.size.h);
                        }
                    }
                }
                self.presented = Some((surface_id, state.current_commit()));
                Some(())
            })
            .ok()?
        })
    }
}
