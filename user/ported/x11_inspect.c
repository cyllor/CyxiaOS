/* Query the real guest window manager; this creates no substitute windows.
 * SPDX-License-Identifier: MIT
 */
#include <X11/Xlib.h>
#include <X11/Xatom.h>
#include <X11/Xutil.h>
#include <stdio.h>
#include <unistd.h>

static int failed;
static int error_handler(Display *d, XErrorEvent *event)
{
    (void)d;
    /* A client can close between the list and the individual query. */
    if (event->error_code != BadWindow) failed = 1;
    return 0;
}

static void quoted(const char *text)
{
    putchar('"');
    if (text) for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p == '"' || *p == '\\') printf("\\%c", *p);
        else if (*p < 32 || *p >= 127) printf("\\u%04x", *p);
        else putchar(*p);
    }
    putchar('"');
}

static unsigned long property(Display *d, Window w, const char *name, Atom type,
                              unsigned char **data)
{
    Atom actual;
    int format;
    unsigned long count = 0, remaining;
    *data = NULL;
    if (XGetWindowProperty(d, w, XInternAtom(d, name, False), 0, 2048, False,
                           type, &actual, &format, &count, &remaining, data) != Success
            || actual != type || format != 32 || remaining) {
        if (*data) XFree(*data);
        *data = NULL;
        return 0;
    }
    return count;
}

static int emit_client(Display *d, Window root, Window w)
{
    Window child;
    XWindowAttributes attr;
    if (!XGetWindowAttributes(d, w, &attr) || attr.map_state != IsViewable) return 0;
    int x, y;
    if (!XTranslateCoordinates(d, w, root, 0, 0, &x, &y, &child)) return 0;
    char *title = NULL;
    XClassHint cls = {0};
    XFetchName(d, w, &title);
    XGetClassHint(d, w, &cls);
    printf("X11_INSPECT WINDOW {\"id\":%lu,\"x\":%d,\"y\":%d,\"width\":%d,\"height\":%d,\"title\":",
           w, x, y, attr.width, attr.height);
    quoted(title);
    printf(",\"class\":"); quoted(cls.res_class);
    printf(",\"instance\":"); quoted(cls.res_name);
    unsigned char *pid = NULL;
    if (property(d, w, "_NET_WM_PID", XA_CARDINAL, &pid) == 1)
        printf(",\"pid\":%lu", ((unsigned long *)pid)[0]);
    if (pid) XFree(pid);
    puts("}");
    if (title) XFree(title);
    if (cls.res_class) XFree(cls.res_class);
    if (cls.res_name) XFree(cls.res_name);
    return 1;
}

/* The pinned twm sets _MIT_PRIORITY_COLORS and selects the exclusive
 * SubstructureRedirectMask on the root. Never reinterpret a malformed EWMH
 * property as a non-EWMH session. The host must also opt in to this path. */
static int twm_root(Display *d, Window root)
{
    XWindowAttributes attr;
    if (!XGetWindowAttributes(d, root, &attr)
            || !(attr.all_event_masks & SubstructureRedirectMask)) return 0;
    Atom ewmh = XInternAtom(d, "_NET_SUPPORTING_WM_CHECK", False);
    Atom colors = XInternAtom(d, "_MIT_PRIORITY_COLORS", True);
    if (colors == None) return 0;
    int count = 0, has_colors = 0, has_ewmh = 0;
    Atom *properties = XListProperties(d, root, &count);
    for (int i = 0; i < count; ++i) {
        if (properties[i] == colors) has_colors = 1;
        if (properties[i] == ewmh) has_ewmh = 1;
    }
    if (properties) XFree(properties);
    return has_colors && !has_ewmh;
}

static unsigned long twm_clients(Display *d, Window root)
{
    /* twm reparents each client directly into one frame under the root.
     * Check the client's ICCCM state, not the title bar or an inner widget. */
    Window tree_root, parent, *frames = NULL;
    unsigned int frame_count = 0;
    unsigned long emitted = 0;
    Atom state = XInternAtom(d, "WM_STATE", False);
    if (!XQueryTree(d, root, &tree_root, &parent, &frames, &frame_count)) {
        failed = 1;
        return 0;
    }
    for (unsigned int i = 0; i < frame_count; ++i) {
        Window *children = NULL;
        unsigned int count = 0;
        if (!XQueryTree(d, frames[i], &tree_root, &parent, &children, &count)) continue;
        for (unsigned int j = 0; j < count; ++j) {
            unsigned char *data = NULL;
            if (property(d, children[j], "WM_STATE", state, &data) == 2
                    && ((long *)data)[0] == NormalState)
                emitted += emit_client(d, root, children[j]);
            if (data) XFree(data);
        }
        if (children) XFree(children);
    }
    if (frames) XFree(frames);
    return emitted;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("X11_INSPECT START pid=%ld\n", (long)getpid());
    XSetErrorHandler(error_handler);
    Display *d = XOpenDisplay(":0");
    if (!d) { puts("X11_INSPECT FAIL display"); return 1; }
    Window root = DefaultRootWindow(d);
    unsigned char *data = NULL;
    unsigned long emitted = 0;
    unsigned long count = property(d, root, "_NET_SUPPORTING_WM_CHECK", XA_WINDOW, &data);
    if (count == 1) {
        Window wm = ((Window *)data)[0];
        XFree(data);
        count = property(d, wm, "_NET_SUPPORTING_WM_CHECK", XA_WINDOW, &data);
        int valid_wm = count == 1 && ((Window *)data)[0] == wm;
        if (data) XFree(data);
        if (!valid_wm) { XCloseDisplay(d); puts("X11_INSPECT FAIL wm-self-check"); return 1; }
        puts("X11_INSPECT WM_READY");
        count = property(d, root, "_NET_CLIENT_LIST", XA_WINDOW, &data);
        for (unsigned long i = 0; i < count; ++i)
            emitted += emit_client(d, root, ((Window *)data)[i]);
        if (data) XFree(data);
    } else {
        if (data) XFree(data);
        if (!twm_root(d, root)) { XCloseDisplay(d); puts("X11_INSPECT FAIL wm"); return 1; }
        puts("X11_INSPECT TWM_READY");
        emitted = twm_clients(d, root);
    }
    XSync(d, False);
    XCloseDisplay(d);
    if (failed) puts("X11_INSPECT FAIL protocol");
    else printf("X11_INSPECT PASS windows=%lu\n", emitted);
    return failed ? 1 : 0;
}
