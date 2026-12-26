#include <string.h>
#include "../../../user/fusion/glyphs.h"
// Host-only asset compiler. The guest uses the resulting pixels and glyph masks
// without linking any macOS framework or loading a font at runtime.
#include <CoreGraphics/CoreGraphics.h>
#include <CoreText/CoreText.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

enum { W=1024, H=768, WATER=487 };
static uint32_t pixels[H][W];
static CGContextRef g;
static double clamp(double v) { return fmin(1,fmax(0,v)); }
static uint32_t mix(uint32_t a,uint32_t b,double t) {
    t=clamp(t);
    uint32_t c=0;
    for (int s=0;s<=16;s+=8)
        c |= (uint32_t)(((a>>s)&255)*(1-t)+((b>>s)&255)*t+.5)<<s;
    return c;
}
static double hash(unsigned x) {
    x=(x^(x>>16))*0x7feb352dU; x=(x^(x>>15))*0x846ca68bU;
    return (x^(x>>16))/4294967296.;
}
static double noise(double x) {
    int i=floor(x);
    double t=x-i;
    return (hash(i)-.5)*(1-t)+(hash(i+1)-.5)*t;
}
static double rough(double x) {
    double sum=0;
    for (int scale=1;scale<=128;scale*=2)
        sum+=pow(scale,.8)*noise(x/scale+scale*17);
    return sum;
}
static void paint(uint32_t rgb,double alpha) {
    CGContextSetRGBFillColor(g,(rgb>>16)/255.,((rgb>>8)&255)/255.,(rgb&255)/255.,alpha);
}
static void stroke(uint32_t rgb,double alpha,double width) {
    CGContextSetRGBStrokeColor(g,(rgb>>16)/255.,((rgb>>8)&255)/255.,(rgb&255)/255.,alpha);
    CGContextSetLineWidth(g,width);
    CGContextSetLineCap(g,kCGLineCapRound);
    CGContextStrokePath(g);
}
#define MOVE(x,y) CGContextMoveToPoint(g,x,y)
#define LINE(x,y) CGContextAddLineToPoint(g,x,y)
#define CURVE(a,b,c,d,e,f) CGContextAddCurveToPoint(g,a,b,c,d,e,f)
#define FILL(c) do {paint(c,1); CGContextFillPath(g);} while(0)
static void circle(double x,double y,double r,uint32_t color) {
    paint(color,1); CGContextFillEllipseInRect(g,CGRectMake(x-r,y-r,2*r,2*r));
}
static void box(double x,double y,double w,double h,double r,uint32_t c) {
    CGPathRef path=CGPathCreateWithRoundedRect(CGRectMake(x,y,w,h),r,r,NULL);
    CGContextAddPath(g,path); FILL(c); CGPathRelease(path);
}
static void landscape(void) {
    // Dusk with six ridgelines and wind-distorted lake reflections.
    uint32_t sky[]={0x101d42,0x264478,0x846a9e,0xed8f90,0xffb885,0xffcd99};
    int levels[]={0,160,277,362,415,WATER};
    for (int y=0;y<WATER;y++) for (int x=0;x<W;x++) {
        int k=0; while (levels[k+1]<y) k++;
        double d=hypot((x-617)*.62,y-396);
        uint32_t c=mix(sky[k],sky[k+1],(y-levels[k])/(double)(levels[k+1]-levels[k]));
        c=mix(c,0xffb18b,.64*exp(-d*d/26000));
        c=mix(c,0xffecd0,.65*exp(-d/43));
        double cloud=rough(y*2.1+x*.035+rough(x)*.09+3400);
        c=mix(c,0xffbfd3,clamp((cloud-8)*.014)*clamp((y-160)/215.));
        if (y<250 && hash(y*W+x)>.99957) c=mix(c,0xffffff,.2+hash(x+y)*.6);
        pixels[y][x]=c;
    }
    circle(617,399,31,0xfff2c9);
    for (int i=0;i<6;i++) {
        double x=765+i*18,y=291+i*4+noise(i+80)*37,w=4+hash(i+5)*5;
        MOVE(x-w,y-3); CURVE(x-3,y-3,x-1,y,x,y); CURVE(x+2,y-3,x+5,y-4,x+w,y-4);
        stroke(0x432e55,.7,1.3);
    }
    uint32_t ridge[]={0xbe7486,0x915d83,0x644e7e,0x393e6c,0x21345a,0x101f3c};
    for (int i=0;i<6;i++) {
        int base=439+i*9;
        for (int x=0;x<W;x++) {
            double t=fabs(x-610.)/545.;
            double side=(i%2 ? x>610 : x<610) ? 1.0 : .46;
            double h=(145+i*6)*t*side+rough(x+413*i+23)*(1.1+t)-i*14;
            h+=22*sin(x/91.+i*23)*t;
            if (i==0) h+=8;
            if (i>=4) h+=hash(x*317+i)*9;
            if (h<=0) continue;
            // A soft reflection below each shoreline blends into the next ridge.
            for (int y=base+1; y<WATER && y<base+h; y++) {
                double haze=.58*exp(-(y-base)/26.)+.08*noise(y*10.+x/42.);
                pixels[y][x]=mix(pixels[y][x],ridge[i],haze);
            }
            for (int y=fmax(0,base-h);y<=base;y++) {
                uint32_t c=mix(ridge[i],0xffad9a,exp((y-base)/29.)*(.33-i*.055));
                pixels[y][x]=mix(c,0xffb784,.37*exp(-fabs(x-617.)/94.));
            }
        }
    }
    for (int y=WATER;y<H;y++) for(int x=0;x<W;x++) {
        double dy=y-WATER, wave=noise(y*2.1+x/40.)+.4*noise(x/11.+y*3.4);
        int sx=fmin(W-1,fmax(0,x+wave*(12+dy*.29)));
        int sy=fmin(WATER-1,fmax(0,WATER-1-dy*.88+wave*(5+dy*.18)));
        uint32_t c=mix(pixels[sy][sx],0x192951,.28+dy/360.);
        c=mix(c,0xffaf81,clamp(.66-dy/320.)*exp(-fabs(x-617.)/68.));
        if(fabs(x-617+wave*93)<(12+dy*.3)*hash(y) && wave>.03)
            c=mix(c,0xffdb90,1-dy/165.);
        pixels[y][x]=mix(c,0xffc6ad,clamp(wave-.22)*.28);
    }
    for(int x=0;x<W;x++) {
        double edge=fmax(0,(fabs(x-520.)-206)/310.);
        double ground=H+18-215*edge+rough(x+3100)*1.35;
        double h=17+hash(x)*60*edge;
        if(hash(x+223)>.89) h*=1.85;
        if(x%3==0 && ground-h<H) {
            for(int i=0;i<h;i++) {
                double span=(.05+hash(i+x*313)*.11)*i;
                MOVE(x-span,ground-h+i); LINE(x,ground-h+i*.88); LINE(x+span,ground-h+i);
                FILL(0x0a1930);
            }
        }
        for(int y=ground;y<H;y++) pixels[y][x]=0x0a1930;
    }
    for (int y=0;y<H;y++) for(int x=0;x<W;x++) {
        double grain=(hash(x+W*y)-.5)*.023;
        pixels[y][x]=mix(pixels[y][x],grain>0?0xffffff:0, fabs(grain));
    }
}
static void icon(int index) {
    uint32_t top[]={0x60d3ff,0xffda69,0x495779,0xb7a0ff,0xff9390};
    uint32_t bottom[]={0x1769f4,0xf69229,0x151d3c,0x6746e7,0xe23e66};
    CGContextSaveGState(g);
    CGPathRef path=CGPathCreateWithRoundedRect(CGRectMake(2,2,60,60),16,16,NULL);
    CGContextAddPath(g,path); CGContextClip(g); CGPathRelease(path);
    for(int y=0;y<64;y++) {
        paint(mix(top[index],bottom[index],y/64.),1);
        CGContextFillRect(g,CGRectMake(0,y,64,1));
    }
    if(index==0) {
        box(12,17,17,15,4,0xbcefff); box(12,21,40,26,4,0xbcefff);
        box(12,26,40,22,4,0xffffff);
    } else if(index==1) {
        box(16,13,32,38,4,0xfffdf4);
        for(int y=24;y<43;y+=8) { MOVE(23,y); LINE(y==40?35:41,y); stroke(0xf2aa3f,1,2.4); }
    } else if(index==2) {
        MOVE(16,21); LINE(27,32); LINE(16,43); stroke(0x63f5e7,1,3.8);
        MOVE(31,43); LINE(47,43); stroke(0xffffff,1,3.8);
    } else if(index==3) {
        for(int i=0;i<3;i++) {
            int x=i==1?39:24, y=19+i*13;
            MOVE(15,y); LINE(49,y); stroke(0xffffff,1,3);
            circle(x,y,6,0xffffff); circle(x,y,2.5,0x946ae8);
        }
    } else {
        CGContextAddArc(g,32,34,16,-1.02,4.16,0);
        stroke(0xffffff,1,4);
        MOVE(32,14); LINE(32,32); stroke(0xffffff,1,4);
    }
    CGContextRestoreGState(g);
}

static CGContextRef canvas(int w,int h) {
    CGColorSpaceRef cs=CGColorSpaceCreateDeviceRGB();
    CGContextRef c=CGBitmapContextCreate(pixels,w,h,8,w*4,cs,kCGImageAlphaPremultipliedFirst|kCGBitmapByteOrder32Little);
    CGColorSpaceRelease(cs);
    CGContextTranslateCTM(c,0,h);
    CGContextScaleCTM(c,1,-1);
    return c;
}
static void font(FILE *f, const char *chars, int size, int cell, CFStringRef name) {
    CTFontRef face=CTFontCreateWithName(name,size,NULL);
    CFStringRef str=CFStringCreateWithCString(NULL,chars,kCFStringEncodingUTF8);
    CGColorSpaceRef gray=CGColorSpaceCreateDeviceGray();
    uint8_t mask[128*128];
    CGContextRef c=CGBitmapContextCreate(mask,cell,cell,8,cell,gray,kCGImageAlphaNone);
    CGContextSetGrayFillColor(c,1,1);
    for (int i=0;i<CFStringGetLength(str);i++) {
        UniChar u=CFStringGetCharacterAtIndex(str,i);
        CTFontRef selected=CTFontCreateForString(face,str,CFRangeMake(i,1));
        CGGlyph glyph;
        if(!CTFontGetGlyphsForCharacters(selected,&u,&glyph,1)) exit(2);
        CGSize advance;
        CTFontGetAdvancesForGlyphs(selected,kCTFontOrientationHorizontal,&glyph,&advance,1);
        memset(mask,0,cell*cell);
        CGPoint origin=CGPointMake(1,cell-size-1);
        CTFontDrawGlyphs(selected,&glyph,&origin,1,c);
        fputc(lround(advance.width),f);
        fwrite(mask,1,cell*cell,f);
        CFRelease(selected);
    }
    CGContextRelease(c);
    CGColorSpaceRelease(gray);
    CFRelease(str);
    CFRelease(face);
}
// Installer backdrop and the miniature desktop shown on the welcome page.
// The panel and text are drawn by the guest so focus and progress stay live.
static void setup_assets(FILE *f) {
    static uint32_t side[H][356], preview[246][556];
    for (int y=0;y<H;y++) for (int x=0;x<356;x++) {
        // Keep the sun round and widen the field of view toward the edges.
        double dx=x-178;
        int sy=y*9/10, sx=lround(617+dx*(.9+.7*dx*dx/(178.*178.)));
        double tint=.09+.77*clamp((411.-y)/176.)+.48*clamp((y-573.)/170.);
        side[y][x]=mix(pixels[sy][sx],0x0b1834,tint);
    }
    fwrite(side,1,sizeof side,f);
    for (int y=0;y<246;y++) for (int x=0;x<556;x++) {
        uint32_t c=mix(0xedf3ff,0xdce9fc,(y+x*.3)/412.);
        if (x%16==6 && y%16==6) c=mix(c,0x719bd2,.32);
        double d=hypot(fmax(0,fabs(x-278.)-117),fmax(0,fabs(y-126.)-81));
        c=mix(c,0x244164,.27*exp(-d/11));
        if(x>=154 && x<402 && y>=16 && y<202)
            c=pixels[(y-16)*H/186][(x-154)*W/248];
        preview[y][x]=c;
    }
    memcpy(pixels,preview,sizeof preview);
    g=canvas(556,246);
    CGPathRef bezel=CGPathCreateWithRoundedRect(CGRectMake(152,14,252,190),10,10,NULL);
    CGContextAddPath(g,bezel); stroke(0x162643,1,6);CGPathRelease(bezel);
    box(263,207,30,17,2,0x8295b0);
    box(233,221,90,5,2,0x526781);
    box(223,171,110,25,8,0x273753);
    for (int i=0;i<5;i++) {
        CGContextSaveGState(g);
        CGContextTranslateCTM(g,228+i*21,175);
        CGContextScaleCTM(g,.26,.26);
        icon(i);
        CGContextRestoreGState(g);
    }
    CGContextRelease(g);
    fwrite(pixels,1,sizeof preview,f);
    char alphabet[96];
    for(int i=0;i<96;i++) alphabet[i]=i==95?0:32+i;
    font(f,alphabet,15,24,CFSTR("HelveticaNeue"));
    font(f,alphabet,17,24,CFSTR("HelveticaNeue-Medium"));
    font(f,alphabet,26,36,CFSTR("HelveticaNeue-Bold"));
    font(f,alphabet,36,48,CFSTR("HelveticaNeue-Bold"));
}

int main(int argc,char **argv) {
    if(argc!=3 && argc!=2) return 1;
    FILE *f=fopen(argv[1],"wb");
    if(!f) return 1;
    if(argc==3 && !strcmp(argv[2],"--kernel-font")) {
        char alphabet[96];
        for(int i=0;i<96;i++) alphabet[i]=i==95?0:32+i;
        font(f,alphabet,15,24,CFSTR("Menlo-Regular"));
        return fclose(f);
    }
    g=canvas(W,H);
    landscape();
    CGContextRelease(g);
    if(argc==2) { setup_assets(f); return fclose(f); }
    if(!strcmp(argv[2],"--session")) {
        // Fixed offsets in the 2 MiB loader-owned boot reservation.
        for(int y=0;y<H;y++) for(int x=0;x<W;x++) {
            uint32_t c=pixels[y][x];
            uint16_t rgb=((c>>8)&0xf800)|((c>>5)&0x7e0)|((c>>3)&31);
            fwrite(&rgb,2,1,f);
        }
        for(int i=0;i<3;i++) {
            memset(pixels,0,64*64*4);
            g=canvas(64,64); icon(i==0?3:i==1?0:1); CGContextRelease(g);
            fwrite(pixels,4,64*64,f);
        }
        char alphabet[96];
        for(int i=0;i<96;i++) alphabet[i]=i==95?0:32+i;
        font(f,alphabet,15,24,CFSTR("Menlo-Regular"));
        font(f,CJK,16,24,CFSTR("PingFangSC-Medium"));
        font(f,alphabet,24,32,CFSTR("HelveticaNeue-Bold"));
        font(f,CJK,23,32,CFSTR("PingFangSC-Semibold"));
        return fclose(f);
    }
    fwrite(pixels,4,W*H,f);
    for (int i=0;i<5;i++) {
        memset(pixels,0,64*64*4);
        g=canvas(64,64);
        icon(i);
        CGContextRelease(g);
        fwrite(pixels,4,64*64,f);
    }
    font(f,argv[2],15,24,CFSTR("PingFangSC-Medium"));
    font(f,argv[2],20,32,CFSTR("PingFangSC-Semibold"));
    font(f,"0123456789:",82,108,CFSTR("HelveticaNeue-Light"));
    font(f,argv[2],15,24,CFSTR("Menlo-Regular"));
    return fclose(f);
}
