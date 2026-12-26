// A single freestanding EL0 desktop client for the Fusion development image.
// No device addresses or kernel pointers are part of the client ABI.
#include <stdint.h>
#include <stdbool.h>
#include "glyphs.h"
#include "pointer.h"
enum { W=1024,H=768, INK=0x132441, MUTED=0x526582, BLUE=0x1854c7,
       WHITE=0xffffff, LIGHT=0xf3f7fd, GREEN=0x007a64, PANEL=0x142443 };
static uint32_t *const fb=(void*)0x200000;
static const uint8_t *const assets=(void*)0x600000;
static const char *const names[]={"系统信息","磁盘","便笺"};
typedef struct { uint64_t input,irq,calls,disk,seconds; } Event;
static Event exchange(uint64_t rect) {
    register uint64_t a asm("x0")=rect;
    register uint64_t b asm("x1"),c asm("x2"),d asm("x3"),e asm("x4");
    asm volatile("svc #0x71":"+r"(a),"=r"(b),"=r"(c),"=r"(d),"=r"(e)::"memory","cc");
    return (Event){a,b,c,d,e};
}
static void pixel(int x,int y,uint32_t c) {
    if((unsigned)x<W && (unsigned)y<H) fb[y*W+x]=c;
}
static void box(int x,int y,int w,int h,int r,uint32_t c){
    for(int j=0;j<h;j++){
        int d=r-(j<h/2?j:h-j-1),a=0;
        if(d>0)while((r-a)*(r-a)+d*d>r*r)a++;
        for(int i=a;i<w-a;i++) pixel(x+i,y+j,c);
    }
}
static uint32_t blend(uint32_t c,uint32_t bg,unsigned alpha){
    unsigned a=alpha+1,b=256-a;
    return ((((c&0xff00ff)*a+(bg&0xff00ff)*b)>>8)&0xff00ff)|
           ((((c&0xff00)*a+(bg&0xff00)*b)>>8)&0xff00);
}
static int text(int x,int y,const char *s,int big,uint32_t c) {
    int n=big?32:24;
    const uint8_t *font=assets+0x18c000+(big?(95+(sizeof(CJK)-1)/3)*577:0);
    while(*s) {
        int i=(uint8_t)*s-32;
        if((uint8_t)*s>=128){
            const char *q=CJK;
            while(*q && !(q[0]==s[0]&&q[1]==s[1]&&q[2]==s[2])) q+=3;
            i=*q?95+(int)(q-CJK)/3:31;
            s+=3;
        }else{s++;if(i<0||i>94)continue;}
        const uint8_t *g=font+i*(1+n*n);
        for(int row=0;row<n;row++)for(int j=0;j<n;j++){
            unsigned a=g[1+row*n+j];
            if(!a || (unsigned)(x+j)>=W || (unsigned)(y+row)>=H)continue;
            int pos=(y+row)*W+x+j;
            fb[pos]=blend(c,fb[pos],a);
        }
        x+=*g;
    }
    return x;
}
static int number(int x,int y,uint64_t v,int size){
    char buf[22];int n=21;buf[n]=0;
    do {buf[--n]='0'+v%10;v/=10;}while(v);
    return text(x,y,buf+n,size,INK);
}
static void wallpaper(void){
    const uint16_t *p=(const void*)assets;
    for(int i=0;i<W*H;i++){
        unsigned v=p[i];
        fb[i]=((v&0xf800)<<8)|((v&0x7e0)<<5)|((v&31)<<3);
    }
}
static void icon(int x,int y,int k){
    const uint32_t *p=(const void*)(assets+0x180000+k*16384);
    for(int j=0;j<64;j++)for(int i=0;i<64;i++){
        unsigned v=p[j*64+i];
        if(v>>24)pixel(x+i,y+j,v);
    }
}
static void metric(int x,const char *name,uint64_t v,const char *suffix){
    box(x,271,196,99,12,WHITE);
    text(x+18,284,name,0,MUTED);
    int end=number(x+18,317,v,1);
    text(end+6,324,suffix,0,MUTED);
}
static void row(int y,const char *label,const char *value,uint32_t color){
    text(225,y,label,0,MUTED);text(451,y,value,0,color);
}
static void render(int app, Event e, const char *note,int len,const Pointer *mouse){
    wallpaper();
    box(0,0,W,42,0,0x0f1c37);
    for(int j=-11;j<=11;j++){
        int w=11-(j<0?-j:j);
        box(32-w,21+j,2*w+1,1,0,j<0?0x7dede0:0x65a3ff);
    }
    box(30,19,5,5,2,PANEL);
    text(54,9,"CyxiaOS",0,WHITE);
    text(154,9,"开发版",0,0x93b9ff);
    text(757,9,"VMware Fusion   /   ARM64",0,0xc6d7f1);
    box(331,642,362,108,22,0x11203d);
    for(int i=0;i<3;i++){
        int x=370+i*110;
        if(mouse->hover==i)box(x-14,649,92,94,15,mouse->down?BLUE:0x426091);
        else if(app==i)box(x-14,649,92,94,15,0x2e4774);
        icon(x,653,i);
        text(x+(i==0?0:16),717,names[i],0,WHITE);
    }
    if(app<0)return;
    box(178,163,668,406,22,0x243253);
    box(178,156,668,406,20,LIGHT);
    box(178,156,668,70,20,WHITE);box(178,195,668,32,0,WHITE);
    text(210,176,names[app],1,INK);
    box(788,175,32,32,16,mouse->hover==CLOSE_PANEL?0xffc1c1:0xe9eff8);
    for(int i=-5;i<=5;i++){
        box(803+i,190+i,2,2,0,MUTED);box(803-i,190+i,2,2,0,MUTED);
    }
    if(app==0){
        text(210,239,"CyxiaOS   /   EL0",0,BLUE);
        text(703,239,"运行中",0,GREEN);
        metric(210,"运行时间",e.seconds,"秒");
        metric(414,"中断计数",e.irq,"");
        metric(618,"系统调用",e.calls,"");
        row(390,"内核","ARM64 EL1   /   1 vCPU   /   256 MiB",INK);
        row(423,"用户空间","EL0   /   SVC   /   1024 x 768",INK);
        unsigned devices=(e.input>>49)&7;
        int keyboard=devices&1, has_mouse=devices&6;
        row(456,"USB 输入",keyboard&&has_mouse?"键盘和鼠标已连接":keyboard?"键盘已连接":has_mouse?"鼠标已连接":"未检测到设备",keyboard&&has_mouse?GREEN:MUTED);
        if(has_mouse) {
            text(635,456,has_mouse==6?"81+82":"USB",0,MUTED);
            text(697,456,"点击",0,MUTED);
            number(739,456,mouse->clicks%10000,0);
        }
    } else if(app==1) {
        text(210,249,"NVMe   /   PCIe",0,BLUE);
        if((uint32_t)e.disk){
            int end=number(210,286,(uint32_t)e.disk/2048,1);
            text(end+10,292,"MiB",0,MUTED);
            box(210,344,604,14,7,0xc9d7ec);
            int width=(int)((e.disk>>32)*604/(uint32_t)e.disk);
            if(width)box(814-width,344,width,14,6,0x7961db);
            box(210,344,(int)(63488*604/(uint32_t)e.disk),14,6,0x296ce0);
            row(385,"EFI 系统分区","CYXIAOS    31 MiB",BLUE);
            row(418,"Chromium 158",width?"V5   /   离线包已检测到":"未安装",INK);
            row(451,"磁盘状态","只读",GREEN);
        }else text(210,312,"未检测到启动分区",0,MUTED);
    } else {
        text(210,242,"输入英文和数字，本次会话后清除",0,MUTED);
        box(210,285,604,201,12,WHITE);
        for(int i=0;i<len;i++){
            char ch[2]={note[i],0};
            text(225+(i%60)*9,300+(i/60)*27,ch,0,INK);
        }
        box(226+(len%60)*9,303+(len/60)*27,2,19,0,BLUE);
    }
    text(210,514,"F1   系统信息      F2   磁盘      F3   便笺      Esc   关闭",0,MUTED);
}
static int ascii(unsigned key,unsigned shift){
    if(key>=4&&key<=29)return (shift?'A':'a')+key-4;
    if(key>=30&&key<=39)return (shift?"!@#$%^&*()":"1234567890")[key-30];
    if(key==44)return ' ';
    if(key>=45&&key<=56)return (shift?"_+{}|~:\"~<>?":"-=[]\\#;'\x60,./")[key-45];
    return 0;
}
static void pointer(int x,int y){
    for(int j=0;j<21;j++)for(int i=0;i<=j*2/3;i++)
        if(j<14 || i<=5)pixel(x+i,y+j,(!i||i==j*2/3||j==20||j==13)?PANEL:WHITE);
}
__attribute__((section(".text.start"))) void _start(void){
    int app=0,len=0,x=0,y=0;
    char note[360];
    uint32_t under[21*16];
    Pointer mouse={.hover=OUTSIDE};
    uint64_t rect=0,last=~0ULL;
    for(;;){
        Event e=exchange(rect);
        unsigned key=e.input&255;

        int redraw=last==~0ULL || (last!=e.seconds && app==0) || key!=0;
        if(key>=58&&key<=60)app=key-58;
        if(key==43)app=(app+1)%3;
        if(key==41)app=-1;
        if(key && app==2){
            int c=ascii(key,(e.input>>8)&0x22);
            if(key==42 && len)len--;
            if(c && len<359)note[len++]=c;
        }
        redraw |= update_pointer(&mouse,e.input,&app);
        int nx=mouse.x, ny=mouse.y;
        rect=0;
        if(!redraw && nx==x && ny==y)continue;
        if(redraw){
            render(app,e,note,len,&mouse);
            last=e.seconds;
            rect=((uint64_t)W<<32)|((uint64_t)H<<48);
        }else{
            for(int j=0;j<21;j++)for(int i=0;i<16;i++)pixel(x+i,y+j,under[j*16+i]);
            int left=x<nx?x:nx,top=y<ny?y:ny;
            int right=(x>nx?x:nx)+16,bottom=(y>ny?y:ny)+21;
            if(right>W)right=W;
            if(bottom>H)bottom=H;
            rect=left|((uint64_t)top<<16)|((uint64_t)(right-left)<<32)|((uint64_t)(bottom-top)<<48);
        }
        x=nx;y=ny;
        for(int j=0;j<21;j++)for(int i=0;i<16;i++)
            under[j*16+i]=(x+i<W && y+j<H)?fb[(y+j)*W+x+i]:0;
        pointer(x,y);
    }
}
