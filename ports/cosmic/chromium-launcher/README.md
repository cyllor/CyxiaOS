# Chromium for the COSMIC dock

This applet is part of the ARM64 offline desktop trial. The panel supplies a Wayland socket and a log pipe. The applet uses a 64 × 64 logical surface with an eight-pixel inset. One left click, Enter or Space invokes the private test ioctl on descriptor 2. Only the launcher image started by the panel can request the pinned browser. The request supplies no path or command line. A guest session runs one browser instance.

Run `./install.sh "$CYXIA_SYSROOT"` on the staged desktop before building the `v0303-desktop-chrome-selftest` kernel. Set `CARGO_TARGET_DIR` to the external Cargo build directory and make the locked dependencies available offline. This sets the dock centre to the workspace switcher and Chromium, keeps the dock visible, and uses a corner radius that fits its initial width. The panel needs a Wayland-capable static Mesa build. Rebuild the Smithay dependency when changing its static EGL archive.

The unpremultiplied 48 × 48 BGRA pixels in `chromium.bgra` come from Chromium 158 at `chrome/app/theme/chromium/product_logo_48.png`. See `LICENSE.chromium`. The client premultiplies alpha before committing the Wayland ARGB8888 buffer.
