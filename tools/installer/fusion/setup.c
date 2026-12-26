// English installer UI. No disk or filesystem protocols are used here.
#include "setup.h"

extern void bind_console(System *);
extern int graphics(void);
extern bool present(const void *);
extern uint32_t next_event(int32_t *, int32_t *);
extern const uint8_t setup_art[];

#ifdef BROWSER_BYTES
#define CAPACITY "1 GiB"
#define LAYOUT "EFI system + Chromium V5"
#else
#define CAPACITY "32 MiB"
#define LAYOUT "One EFI system partition"
#endif

enum { W=1024, H=768, SIDE=356, PREVIEW_W=556, PREVIEW_H=246 };
enum { INK=0x142444, MUTED=0x50627d, BLUE=0x215de0, LIGHT=0xf6f9fe,
       WHITE=0xffffff, LINE=0xd5dfed, GREEN=0x097259, MINT=0x82f0db };
enum { BODY, LABEL, BRAND, TITLE };
static uint32_t frame[H][W];
static int32_t mx=731, my=597;
static bool pointer, failed;
static Phase phase;
static unsigned progress;

static void box(int x, int y, int w, int h, int r, uint32_t color) {
    for (int j=0; j<h; j++) {
        int inset=0, d=r-(j<h-1-j ? j : h-1-j);
        if (d>0) while ((r-inset)*(r-inset)+d*d>r*r) inset++;
        for (int i=inset; i<w-inset; i++) frame[y+j][x+i]=color;
    }
}

static void check(int x, int y, uint32_t color) {
    for (int i=0;i<6;i++) box(x+i,y+5+i,3,3,0,color);
    for (int i=0;i<11;i++) box(x+5+i,y+10-i,3,3,0,color);
}

// The asset compiler emits one byte of advance followed by a square alpha mask.
static int text(int x, int y, const char *s, int font, uint32_t color) {
    static const int cells[]={24,24,36,48};
    int n=cells[font];
    const uint8_t *base=setup_art+4*(SIDE*H+PREVIEW_W*PREVIEW_H);
    for (int i=0;i<font;i++) base+=95*(1+cells[i]*cells[i]);
    for (;*s;s++) {
        const uint8_t *glyph=base+(*s-32)*(1+n*n);
        if (y>=0) for (int j=0;j<n;j++) for (int i=0;i<n;i++) {
            unsigned a=glyph[1+j*n+i];
            if (!a || x+i>=W || y+j>=H) continue;
            uint32_t *p=&frame[y+j][x+i];
            a++;
            uint32_t b=256-a;
            uint32_t rb=(((*p&0xff00ff)*b+(color&0xff00ff)*a)>>8)&0xff00ff;
            *p=rb|((((*p&0xff00)*b+(color&0xff00)*a)>>8)&0xff00);
        }
        x+=glyph[0];
    }
    return x;
}

static void center(int x,int y,const char *s,int font,uint32_t color) {
    text(x-text(0,-1,s,font,0)/2,y,s,font,color);
}

static void sidebar(int step) {
    const uint32_t *art=(const uint32_t *)setup_art;
    for (int y=0;y<H;y++) {
        for (int x=0;x<SIDE;x++) frame[y][x]=*art++;
        for (int x=SIDE;x<W;x++) frame[y][x]=LIGHT;
    }
    for (int i=0;i<19;i++) {
        box(62-i,54+i,2*i+1,1,0,MINT);
        box(62-i,90-i,2*i+1,1,0,0x69afff);
    }
    box(58,68,9,9,4,INK);
    text(94,53,"CyxiaOS",BRAND,WHITE);
#ifdef FUSION_NATIVE
    text(95,88,"Native Kernel Installer",BODY,0xc3d5ef);
#else
    text(95,88,"Desktop Installer",BODY,0xc3d5ef);
#endif
    static const char *steps[]={"Welcome","Destination","Review","Install"};
    for (int i=0;i<4;i++) {
        int y=159+i*56;
        if (i<3) box(61,y+34,2,22,0,i<step?MINT:0x8696b8);
        box(45,y,34,34,17,i<step?MINT:i==step?WHITE:0x9baecd);
        if (i>step) box(47,y+2,30,30,15,0x34476b);
        if (i<step) check(53,y+11,INK);
        else {
            char digit[]={(char)('1'+i),0};
            center(62,y+6,digit,LABEL,i==step?BLUE:WHITE);
        }
        text(97,y+6,steps[i],LABEL,i==step?WHITE:i<step?MINT:0xe1e9fa);
    }
    text(44,701,"CyxiaOS   /   ARM64 UEFI",BODY,WHITE);
}

static void heading(const char *title, const char *subtitle) {
    text(412,105,title,TITLE,INK);
    text(413,165,subtitle,LABEL,MUTED);
}

static void detail(int y,const char *key,const char *value) {
    text(437,y,key,BODY,MUTED);
    text(631,y-2,value,LABEL,INK);
}

static void disk_summary(bool review) {
    box(412,238,556,190,16,LINE);
    box(413,239,554,188,15,WHITE);
    box(436,263,42,42,10,0xe9f1ff);
    box(444,275,26,18,4,BLUE);
    box(447,278,20,6,1,WHITE);
    box(463,287,3,3,1,WHITE);
    text(494,272,"NVMe virtual disk",LABEL,INK);
    box(823,267,119,32,16,0xd9f6ec);
    check(835,277,GREEN);
    text(859,273,"Blank disk",BODY,GREEN);
    box(437,325,506,1,0,LINE);
    detail(344,"Capacity",CAPACITY);
    detail(384,review?"Disk layout":"Sector size",review?LAYOUT:"512 bytes");
}

static void button(Controls c,int which,const char *label) {
    bool primary=which==PRIMARY;
    bool disabled=primary && c.page==REVIEW && !c.checked;
    bool hover=pointer && hit(c.page,mx,my)==which;
    int x=primary?788:412, w=primary?180:140;
    if (!disabled && c.focus==which) box(x-4,640,w+8,60,15,0xa1bfff);
    box(x,644,w,52,11,disabled?0xdfe6f1:primary?(hover?0x114bbf:BLUE):LINE);
    if (!primary) box(x+1,645,w-2,50,10,hover?0xe7efff:WHITE);
    center(x+w/2,659,label,LABEL,disabled?0x687994:primary?WHITE:INK);
}

static void draw(Controls c) {
    Page p=c.page;
    int step=p==WELCOME?0:p==REVIEW?2:p==DONE?4:
        (p==WORKING && phase!=SCAN) || p==WRITE_ERROR?3:1;
    sidebar(step);
    const char *left="Shut Down", *right="Continue";
    if (p==WELCOME) {
#ifdef FUSION_NATIVE
        heading("Welcome to CyxiaOS","Install the native ARM64 kernel for VMware Fusion.");
        box(412,228,556,246,16,0x0c182c);
        text(446,265,"CyxiaOS   /   Native kernel",BRAND,WHITE);
#ifdef FUSION_SESSION
        text(446,333,"Development desktop   /   EL0",LABEL,MINT);
        text(446,373,"The Chinese desktop supports USB input and read-only NVMe.",BODY,WHITE);
        text(446,399,"Notes are kept in memory until shutdown.",BODY,WHITE);
#else
        text(446,333,"Read-only graphical console",LABEL,MINT);
        text(446,373,"This build runs kernel diagnostics on one virtual CPU.",BODY,WHITE);
        text(446,399,"Desktop apps and USB input are unavailable after boot.",BODY,WHITE);
#endif
#else
        heading("Welcome to CyxiaOS","Set up CyxiaOS Desktop on this virtual machine.");
        const uint32_t *preview=(const uint32_t *)setup_art+SIDE*H;
        for (int y=0;y<PREVIEW_H;y++) for (int x=0;x<PREVIEW_W;x++) {
            int dx=16-(x<278?x:555-x),dy=16-(y<123?y:245-y);
            if (dx<=0 || dy<=0 || dx*dx+dy*dy<=256)
                frame[228+y][412+x]=preview[y*PREVIEW_W+x];
        }
        center(690,277,"09:41",BRAND,WHITE);
#endif
        text(413,511,"You need one blank " CAPACITY " NVMe virtual disk.",LABEL,INK);
#ifdef BROWSER_BYTES
        text(413,546,"Includes the full Chromium 158 package for offline COSMIC tests.",BODY,MUTED);
#ifdef FUSION_NATIVE
        text(413,570,"Chromium cannot run in this build.",BODY,MUTED);
#else
        text(413,570,"The Chinese UEFI desktop cannot launch Chromium.",BODY,MUTED);
#endif
#else
#ifdef FUSION_NATIVE
        text(413,546,"Startup requires the Fusion 1024 x 768 display mode.",BODY,MUTED);
#else
        text(413,546,"Setup is in English. The installed desktop is in Chinese.",BODY,MUTED);
#endif
#endif
    } else if (p==DESTINATION) {
        heading("Installation disk","Setup found one compatible virtual disk.");
        disk_summary(false);
        text(413,471,"The virtual disk is empty and ready for installation.",BODY,MUTED);
        text(413,502,"Review the installation plan before anything is written.",BODY,MUTED);
        left="Back";
    } else if (p==REVIEW) {
#ifdef BROWSER_BYTES
        heading("Ready to install?","Install CyxiaOS and the offline Chromium 158 volume.");
        text(413,569,"Chromium requires the separate COSMIC test environment.",BODY,MUTED);
#else
        heading("Ready to install?","Setup will create a boot partition and copy CyxiaOS.");
#endif
        disk_summary(true);
        bool focus=c.focus==CHECKBOX || (pointer && hit(p,mx,my)==CHECKBOX);
        box(412,461,556,54,10,focus?0xe0ecff:LIGHT);
        box(428,476,24,24,5,c.checked||focus?BLUE:MUTED);
        if (c.checked) check(431,481,WHITE);
        else box(430,478,20,20,3,WHITE);
        text(467,476,"Use the entire blank disk for CyxiaOS.",LABEL,INK);
        text(413,541,"Once installation starts, keep the virtual machine powered on.",BODY,MUTED);
        left="Back";
        right="Install";
    } else if (p==WORKING) {
        static const char *labels[]={"Checking the image and disk","Rechecking the destination",
            "Copying system files","Verifying system files","Writing and verifying the partition table",
            "Installing Chromium 158","Verifying the Chromium volume",
            "Checking Chromium 158 on the installation disc"};
        heading(phase==SCAN?"Checking your disk":"Installing CyxiaOS",
                phase==SCAN?"Looking for one blank NVMe virtual disk.":"Keep the virtual machine powered on.");
#ifdef BROWSER_BYTES
        if (phase!=SCAN) text(412,277,"Running INSTALL.CYX",BODY,MUTED);
#endif
        text(412,322,labels[phase],LABEL,INK);
        if (phase!=SCAN) {
            char value[]={(char)('0'+progress/10),(char)('0'+progress%10),'%',0};
            text(923,322,value+(progress<10),LABEL,BLUE);
            box(412,374,556,12,6,LINE);
            int w=556*progress/100;
            if (w) box(412,374,w,12,w<12?0:6,BLUE);
        }
    } else if (p==DONE) {
#ifdef FUSION_NATIVE
        heading("Installation complete","The native CyxiaOS kernel is ready to start.");
#else
        heading("Installation complete","CyxiaOS Desktop is ready to start.");
#endif
        box(412,241,556,94,15,0xdff6ef);
        box(438,269,38,38,19,GREEN);
        check(448,282,WHITE);
        text(493,263,"System files and partition table verified",LABEL,GREEN);
        text(493,292,"NVMe virtual disk   /   " CAPACITY,BODY,GREEN);
#ifdef BROWSER_BYTES
        text(412,365,"Chromium 158 verified for offline use with COSMIC only.",BODY,MUTED);
#endif
        text(412,399,"Restart to boot from the virtual disk.",LABEL,INK);
        text(412,439,"If the installer opens again, disconnect the ISO in Fusion",BODY,MUTED);
        text(412,463,"and restart the virtual machine.",BODY,MUTED);
        right="Restart";
    } else {
        heading(p==WRITE_ERROR?"Installation stopped":"Cannot install CyxiaOS",
                p==WRITE_ERROR?"The disk may contain an incomplete installation.":"No data was written to the disk.");
        const char *reason, *help;
        switch(p) {
        case NO_DISK:
            reason="No suitable destination found.";
            help="Boot from the ISO with one writable " CAPACITY " NVMe disk."; break;
        case UNSAFE_DISK:
            reason="The disk contains data or could not be read.";
            help="Keep this disk intact. Attach a new blank virtual disk."; break;
        case CHANGED_DISK:
            reason="The destination changed or could not be checked.";
            help="Check the disk connection and scan again."; break;
        case BAD_IMAGE:
            reason="The installation image failed validation.";
            help="Shut down and use a fresh copy of the installer ISO."; break;
        default:
            reason="A write or verification step failed.";
            help="Keep this disk offline. Use a new disk for the next attempt.";
        }
        box(412,245,556,111,14,0xffebe5);
        text(434,270,reason,LABEL,0x92361e);
        text(434,308,help,BODY,0x783526);
        right=retryable(p)?"Scan Again":"Shut Down";
    }
    if (p!=WORKING) {
        box(412,610,556,1,0,LINE);
        if (secondary(p)) button(c,SECONDARY,left);
        button(c,PRIMARY,right);
        text(412,720,p==REVIEW?"Space to check    /    Tab to move    /    Enter to select":
            "Tab to move    /    Enter to select",BODY,MUTED);
        if (pointer) for (int j=0;j<20 && my+j<H;j++) {
            int a=j<14?0:4, b=j<14?j*3/4:7;
            for (int i=a;i<=b && mx+i<W;i++)
                frame[my+j][mx+i]=i==a || i==b || j==19 ? INK : WHITE;
        }
    }
    if (!present(frame)) failed=true;
}

bool setup_init(System *table) {
    bind_console(table);
    int mode=graphics();
    pointer=mode==2;
    return mode!=0;
}

Action setup_page(Page page) {
    Controls c=controls(page);
    while (!failed) {
        draw(c);
        if (failed) break;
        uint32_t key;
        do { key=next_event(&mx,&my); } while (!key);
        Action action=input(&c,key,mx,my);
        if (action!=STAY) return action;
    }
    return STOP;
}

void setup_progress(Phase current,unsigned percent) {
    static bool started;
    if (failed || (started && phase==current && progress==percent)) return;
    started=true;
    phase=current;
    progress=percent;
    draw(controls(WORKING));
}
