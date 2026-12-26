// AArch64 firmware ABI for the single foreground shell. No OS-owned MMIO.
// Boot services remain active for the lifetime of this application.
#include "../efi.h"

#include "file.h"
typedef struct {
    uint64_t header[3];
    void *clock[4], *address[2], *variables[3], *counter;
    void (*reset)(uint32_t, Status, size_t, void *);
} Runtime;
static System *sys;
static File *state;

void color(size_t attr) { sys->out->color(sys->out, attr); }
void clear_screen(void) { sys->out->clear(sys->out); }
void display(const Char *str) { sys->out->print(sys->out, str); }

bool initialize(void *image, System *table) {
    sys = table;
    sys->boot->watchdog(0, 0, 0, NULL);
    color(7);
    clear_screen();
    // Only open an existing checkpoint file on our own EFI system partition.
    void *interface;
    if (sys->boot->protocol(image, &loaded_guid, &interface)) return false;
    void *device = ((Loaded *)interface)->device;
    if (sys->boot->protocol(device, &fs_guid, &interface)) return false;
    Volume *volume = interface;
    File *root;
    if (volume->open(volume, &root)) return false;
    Status status = root->open(root, &state, L"CYXDATA.BIN", 3, 0);
    root->close(root);
    return !status;
}

Char key(void) {
    size_t index;
    Key k;
    for (;;) {
        if (sys->boot->wait(1, &sys->in->event, &index)) return 0;
        if (!sys->in->read(sys->in, &k) && k.ch) return k.ch;
    }
}

bool transfer(uint64_t sector, void *bytes, size_t length, bool write) {
    if (!state || sector >= 1536 || length > (1536 - sector) * 512 ||
        state->seek(state, sector * 512)) return false;
    size_t actual = length;
    Status status = write ? state->write(state, &actual, bytes)
                          : state->read(state, &actual, bytes);
    return !status && actual == length;
}

bool flush_state(void) { return state && !state->flush(state); }

void reset_vm(bool shutdown) {
    if (state) state->close(state);
    ((Runtime *)sys->runtime)->reset(shutdown ? 2 : 0, 0, 0, NULL);
}

// EFI Graphics Output Protocol and firmware input. Keep a 1024 x 768 canvas
// centered on larger modes. Blt handles the device's native pixel format.
typedef struct { uint32_t version, width, height; } Info;
typedef struct { uint32_t count, current; Info *info; } Mode;
typedef struct Graphics {
    Status (*query)(struct Graphics *, uint32_t, size_t *, Info **);
    Status (*set)(struct Graphics *, uint32_t);
    Status (*blt)(struct Graphics *, const void *, uint32_t, size_t, size_t,
                  size_t, size_t, size_t, size_t, size_t);
    Mode *mode;
} Graphics;
typedef struct { int32_t x, y, z; uint8_t left, right; } Motion;
typedef struct Pointer {
    void *reset;
    Status (*read)(struct Pointer *, Motion *);
    void *event;
} Pointer;
static Graphics *screen;
static Pointer *pointer;
static const Guid gop_guid={0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}};
static const Guid pointer_guid={0x31878c87,0x0b75,0x11d5,{0x9a,0x4f,0x00,0x90,0x27,0x3f,0xc1,0x4d}};
typedef Status (*Locate)(const Guid *,void *,void **);
enum { WIDTH=1024, HEIGHT=768 };

#include "mouse.h"

static const Guid usb_io_guid = {0x2b2f68d6,0x0cd2,0x44cf,{0x8e,0x8b,0xbb,0xa2,0x0b,0x1b,0x5b,0x75}};
static UsbIo *mice[2];
static void *mouse_event;
static MouseState mouse = {.pos = {520, 540}};

static Status receive_mouse(void *data, size_t n, void *context, uint32_t result) {
    Info *info = screen->mode->info;
    if (!result && mouse_report(&mouse, data, n, context == &mice[1],
                                info->width, info->height)) {
        ((Status (*)(void *))sys->boot->event_ops[0])(mouse_event);
    }
    return 0;
}

static bool start_mouse(void) {
    Services *boot = sys->boot;
    void *handles[64];
    size_t bytes = sizeof handles;
    if (boot->locate(2, &usb_io_guid, NULL, &bytes, handles)) return false;
    Status (*create)(uint32_t,size_t,void *,void *,void **) = boot->events[0];
    if (create(0, 0, NULL, NULL, &mouse_event)) return false;
    for (size_t i = 0; i < bytes / sizeof(void *); i++) {
        void *p;
        if (boot->protocol(handles[i], &usb_io_guid, &p)) continue;
        UsbIo *usb = p;
        uint8_t dev[18], iface[9], ep[7];
        if (usb->device(usb, dev) || le16(dev+8) != 0x0e0f || le16(dev+10) != 3 ||
            usb->interface(usb, iface) || iface[2] > 1 || iface[3] || iface[4] != 1 ||
            iface[5] != 3 || iface[6] || iface[7] ||
            usb->endpoint(usb, 0, ep) || ep[2] != 0x81 + iface[2] ||
            ep[3] != 3 || le16(ep+4) != 8) continue;
        UsbIo **slot = &mice[iface[2]];
        if (!*slot && !usb->interrupt(usb, ep[2], true, 8, 8, receive_mouse, slot))
            *slot = usb;
    }
    if (mice[0] || mice[1]) return true;
    ((Status (*)(void *))boot->event_ops[1])(mouse_event);
    mouse_event = NULL;
    return false;
}

// The USB callback runs at raised TPL. Consume its queue without allowing
// firmware notification callbacks to interleave with the foreground reader.
static uint32_t take_mouse(int32_t *x, int32_t *y) {
    size_t old = ((size_t (*)(size_t))sys->boot->tpl[0])(16);
    uint32_t code = mouse_next(&mouse, x, y);
    // WaitForEvent clears the signal. Rearm it if a redraw batched inputs,
    // so keyboard events still get first priority on the next wait.
    bool more = mouse.count || mouse.moved;
    ((void (*)(size_t))sys->boot->tpl[1])(old);
    if (more) ((Status (*)(void *))sys->boot->event_ops[0])(mouse_event);
    return code;
}

// Never unload the application while firmware can call back into its code.
void stop_mouse(void) {
    for (unsigned i = 0; i < 2; i++) {
        if (!mice[i]) continue;
        if (mice[i]->interrupt(mice[i], 0x81+i, false, 0, 0, NULL, NULL))
            reset_vm(true);
        mice[i] = NULL;
    }
    if (mouse_event) ((Status (*)(void *))sys->boot->event_ops[1])(mouse_event);
    mouse_event = NULL;
}

// The installer needs graphics and input only. It must not open a checkpoint.
void bind_console(System *table) { sys = table; }

int graphics(void) {
    Locate locate=(Locate)sys->boot->protocols[5];
    void *p;
    if (locate(&gop_guid,NULL,&p)) return 0;
    screen=p;
    Mode *mode=screen->mode;
    if (!mode || !mode->info) return 0;
    if (mode->info->width<WIDTH || mode->info->height<HEIGHT) {
        for (uint32_t i=0; i<mode->count && i<128; i++) {
            size_t len;
            Info *info;
            if (screen->query(screen,i,&len,&info)) continue;
            bool match=info->width==WIDTH && info->height==HEIGHT;
            ((Status (*)(void *))sys->boot->pool[1])(info);
            if (match && !screen->set(screen,i)) break;
        }
    }
    if (screen->mode->info->width<WIDTH || screen->mode->info->height<HEIGHT) return 0;
    if (start_mouse()) return 2;
    // An unbacked console splitter alone is not evidence of a usable mouse.
    void *handles[16];
    size_t bytes = sizeof handles;
    if (!sys->boot->locate(2, &pointer_guid, NULL, &bytes, handles)) {
        for (size_t i=0; i<bytes/sizeof(void *); ++i) {
            if (handles[i] != sys->stdin_handle &&
                !sys->boot->protocol(handles[i], &pointer_guid, &p)) {
                pointer = p;
                break;
            }
        }
    }
    return pointer ? 2 : 1;
}

bool present(const void *pixels) {
    Info *info=screen->mode->info;
    return !screen->blt(screen,pixels,2,0,0,(info->width-WIDTH)/2,
                        (info->height-HEIGHT)/2,WIDTH,HEIGHT,WIDTH*4);
}

typedef struct {
    uint16_t year;
    uint8_t month,day,hour,minute,second,pad;
    uint32_t nano;
    int16_t zone;
    uint8_t daylight,end;
} Clock;
uint32_t clock_value(void) {
    Clock now;
    Runtime *runtime=sys->runtime;
    if (((Status (*)(Clock *,void *))runtime->clock[0])(&now,NULL)) return 0;
    return (uint32_t)now.month<<24 | (uint32_t)now.day<<16 |
           (uint32_t)now.hour<<8 | now.minute;
}

// Wait for input or a periodic clock refresh without a polling loop.
uint32_t next_event(int32_t *x, int32_t *y) {
    static void *timer;
    static bool pressed;
    void *events[3]={sys->in->event,NULL,NULL};
    size_t count=1,index;
    if (!timer) {
        Status (*create)(uint32_t,size_t,void *,void *,void **)=sys->boot->events[0];
        Status (*set)(void *,uint32_t,uint64_t)=sys->boot->events[1];
        if (create(0x80000000u,0,NULL,NULL,&timer) || set(timer,1,10000000)) timer=NULL;
    }
    if (mouse_event) events[count++]=mouse_event;
    else if (pointer) events[count++]=pointer->event;
    if (timer) events[count++]=timer;
    for (;;) {
        if (sys->boot->wait(count,events,&index)) return 0xffffffffu;
        if (index==0) {
            Key k;
            if (!sys->in->read(sys->in,&k)) return k.scan ? 0x10000u+k.scan : k.ch;
        } else if (events[index]==timer) {
            return 0;
        } else if (events[index]==mouse_event) {
            uint32_t code = take_mouse(x,y);
            if (code) return code;
        } else if (pointer) {
            Motion m;
            if (pointer->read(pointer,&m)) continue;
            int64_t nx=(int64_t)*x+m.x,ny=(int64_t)*y+m.y;
            *x=nx<0?0:nx>=WIDTH?WIDTH-1:nx;
            *y=ny<0?0:ny>=HEIGHT?HEIGHT-1:ny;
            bool click=m.left && !pressed;
            pressed=m.left;
            return click?0x20001:0x20000;
        }
    }
}
