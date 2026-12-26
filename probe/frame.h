// 0.8. Single-window RGB565 test. Only embedded, fixed-size assets are accepted.
#include "jpeg/ce_jpeg.c"
typedef struct { const unsigned char *data; U size; } Sample;
#include "../.build/frames.h"
typedef struct { U size; int w,h; W planes,bits; U format,bytes,x,y,used,important,r,g,b; } Dib;
_Static_assert(sizeof(Dib)==52, "BITMAPINFO + RGB masks");
typedef U (*MakeDib)(U,const Dib*,U,W**,U,U);
typedef struct { U count,elapsed,decode,copy,worst,gap,bytes,vote; } Trial;
static Trial trials[2];
static U surface,bitmap,previous,playing,phase,part,begin,last,index,backward;
static W *pixels;
static const C *fault;
enum { HOME, MOTION, VOTE, FINISHED };
static const C *label(U i) { return i?L"局部刷新    RLE":L"整帧解码    JPEG"; }
static const C *choice(U i) {
    return i==1?L"流畅":i==2?L"卡顿":i==3?L"无画面":i==4?L"花屏或静止":L"未选";
}
static U fps10(Trial *t) {
    if(!t->elapsed) return 0;
    U f=0,v=t->count*10000;
    while(v>=t->elapsed && f<9999) { f++; v-=t->elapsed; }
    return f;
}
static void show_rate(Trial *t) {
    U v=fps10(t),a=0;
    while(v>=10) { v-=10; a++; }
    number(a); put('.'); number(v); add(L" fps");
}
static void paint(U dc) {
    SetBkMode(dc,1);
    fill(dc,0,0,800,480,BG);
    if(phase==MOTION) {
        text(dc,16,0,350,46,AQUA,small,label(part));
        text(dc,342,0,780,46,BRIGHT,small,part?L"观察圆点左右移动":L"观察白色箭头左右移动");
        if(surface) BitBlt(dc,80,48,640,352,surface,0,0,0x00cc0020);
    } else {
        fill(dc,40,24,46,60,AQUA);
        text(dc,53,10,297,74,BRIGHT,big,L"CEProbe  0.8");
        text(dc,345,12,760,72,DIM,small,L"RGB565     /     800 x 480");
        if(phase==HOME) {
            text(dc,20,86,780,157,BRIGHT,big,L"停车后测试    /    全程无声");
            text(dc,24,163,776,218,AQUA,small,L"第一段看地图箭头，第二段看移动圆点");
            text(dc,24,218,776,272,DIM,small,L"每段约 5 秒，结束后请选择画面效果");
            fill(dc,40,284,760,377,AQUA);
            text(dc,40,284,760,377,BG,big,L"开始画面测试    START");
        } else if(phase==VOTE) {
            text(dc,25,86,775,158,AQUA,big,label(part));
            text(dc,15,164,785,240,BRIGHT,big,part?L"刚才圆点移动得怎么样？":L"刚才地图上的箭头移动得怎么样？");
            for(int i=0;i<4;i++) {
                int l=40+i*182;
                fill(dc,l,275,l+174,367,PANEL);
                text(dc,l,275,l+174,367,AQUA,big,choice(i+1));
            }
        } else {
            text(dc,20,82,780,152,fault?GOLD:BRIGHT,big,fault?fault:L"画面测试完成");
            for(int i=0;i<2;i++) {
                int y0=175+i*96;
                Trial *t=trials+i;
                fill(dc,40,y0,760,y0+80,PANEL);
                text(dc,42,y0,307,y0+80,BRIGHT,small,label(i));
                U start=len;
                if(t->count) show_rate(t); else add(L"--");
                report[len]=0; text(dc,308,y0,520,y0+80,AQUA,big,report+start); len=start;
                text(dc,520,y0,755,y0+80,GOLD,small,choice(t->vote));
            }
        }
    }
    fill(dc,40,408,760,470,phase==FINISHED?AQUA:PANEL);
    text(dc,40,408,760,470,phase==FINISHED?BG:BRIGHT,small,
        io_error?L"写入失败    EXIT":playing?L"停止并保存    STOP":L"保存并退出    SAVE AND EXIT");
}
static U hit(U p) {
    U cx=p&65535,cy=p>>16;
    if(cx<40 || cx>=760) return 0;
    if(cy>=408 && cy<470) return 9;
    if(phase==HOME && cy>=284 && cy<377) return 1;
    if(phase==VOTE && cy>=275 && cy<367)
        for(U i=0;i<4;i++) if(cx>=40+i*182 && cx<214+i*182) return i+2;
    return 0;
}
static void video_shutdown(void) {
    if(previous && previous!=0xffffffff) SelectObject(surface,previous);
    if(bitmap) DeleteObject(bitmap);
    if(surface) DeleteDC(surface);
    previous=bitmap=surface=0; pixels=0;
}
static int open_surface(U h) {
    U core=GetModuleHandleW(L"coredll.dll");
    MakeDib make=core?GetProcAddressW(core,L"CreateDIBSection"):0;
    if(!make) { fault=L"CreateDIBSection unavailable"; return 0; }
    U dc=GetDC(h);
    if(dc) { surface=CreateCompatibleDC(dc); ReleaseDC(h,dc); }
    if(!surface) { fault=L"CreateCompatibleDC failed"; return 0; }
    static const Dib info={40,640,-352,1,16,3,0,0,0,0,0,0xf800,0x07e0,0x001f};
    bitmap=make(surface,&info,0,&pixels,0,0);
    if(!bitmap || !pixels) { fault=L"RGB565 DIB failed"; return 0; }
    previous=SelectObject(surface,bitmap);
    if(!previous || previous==0xffffffff) { fault=L"SelectObject failed"; return 0; }
    return 1;
}
// Each packet holds 1..128 RGB565 pixels. Runs can cross scanlines.
static int unpack(const Sample *s) {
    U pos=0,line=0,x0=0;
    while(pos<s->size && line<96) {
        U tag=s->data[pos++],n=(tag&127)+1;
        if((tag&128?2:2*n)>s->size-pos) return 0;
        U k=pos;
        while(n--) {
            if(line>=96) return 0;
            pixels[(128+line)*640+160+x0]=s->data[k]|(s->data[k+1]<<8);
            if(!(tag&128)) k+=2;
            if(++x0==320) { x0=0; line++; }
        }
        pos=tag&128?pos+2:k;
    }
    return line==96 && !x0 && pos==s->size;
}
static void record(void) {
    Trial *t=&trials[part];
    field(L"Frames: ",t->count); field(L" elapsed_ms=",t->elapsed); add(L" rate="); show_rate(t);
    field(L"\r\nDecode_ms=",t->decode); field(L" display_ms=",t->copy);
    field(L" worst_work_ms=",t->worst); field(L" max_interval_ms=",t->gap);
    field(L" compressed_bytes=",t->bytes); add(L"\r\n"); checkpoint();
}
static void end_part(U h,const C *why) {
    if(why) { field(L"LastError: ",GetLastError()); add(L"  "); add(why); add(L"\r\n"); }
    KillTimer(h,2); playing=0;
    record();
    fault=why;
    phase=why?FINISHED:VOTE;
    InvalidateRect(h,0,0);
}
static void start_part(U h) {
    add(part?L"\r\n[Tile RLE 320x96]\r\n":L"\r\n[JPEG 640x352]\r\n");
    checkpoint();
    if(io_error) { end_part(h,L"USB write failed"); return; }
    if(!surface && !open_surface(h)) { end_part(h,fault); return; }
    for(U i=0;i<640*352;i++) pixels[i]=part?0x1a2a:0x1126;
    if(!SetTimer(h,2,33,0)) { end_part(h,L"Timer failed"); return; }
    phase=MOTION; playing=1; index=backward=0; last=begin=GetTickCount();
}
static void video_tick(U h) {
    if(!playing) return;
    Trial *t=trials+part;
    U now=GetTickCount();
    if(t->count && now-begin>=5000) { end_part(h,0); return; }
    const Sample *s=part?tile_samples+index:jpeg_samples+index;
    if(part) {
        if(!unpack(s)) { end_part(h,L"Tile error"); return; }
    } else {
        int w=0,height=0;
        int rc=ce_jpeg_decode_rgb565(s->data,s->size,pixels,640,640,352,&w,&height);
        if(rc || w!=640 || height!=352) { field(L"JPEG error magnitude: ",-rc); end_part(h,L"JPEG error"); return; }
    }
    U decoded=GetTickCount();
    U dc=GetDC(h);
    if(!dc) { end_part(h,L"GetDC failed"); return; }
    int ok=part?BitBlt(dc,240,176,320,96,surface,160,128,0x00cc0020):
                BitBlt(dc,80,48,640,352,surface,0,0,0x00cc0020);
    ReleaseDC(h,dc);
    if(!ok) { end_part(h,L"BitBlt failed"); return; }
    U finish=GetTickCount();
    t->decode+=decoded-now; t->copy+=finish-decoded;
    if(finish-now>t->worst) t->worst=finish-now;
    if(finish-last>t->gap) t->gap=finish-last;
    t->count++; t->bytes+=s->size; t->elapsed=finish-begin; last=finish;
    if(part) index=(index+1)&31;
    else {
        if(index==23) backward=1;
        if(!index) backward=0;
        if(backward) index--; else index++;
    }
    if(t->elapsed>=5000 || t->count>=240) end_part(h,0);
}
static void video_cancel(U h) {
    if(playing) { add(L"Stopped by user\r\n"); end_part(h,L"Stopped"); }
    DestroyWindow(h);
}
static int video_click(U h,U key) {
    if(key==9) { video_cancel(h); return 1; }
    if(key==1 && phase==HOME) start_part(h);
    else if(phase==VOTE && key>=2 && key<=5) {
        trials[part].vote=key-1;
        add(L"Observed: "); add(choice(key-1)); add(L"\r\n"); checkpoint();
        if(!part) { part=1; start_part(h); }
        else phase=FINISHED;
    }
    return 0;
}
static void video_report(void) {
    add(L"\r\n[Summary]\r\n");
    for(int i=0;i<2;i++) {
        Trial *t=trials+i;
        add(label(i)); field(L" frames=",t->count); add(L" rate="); show_rate(t);
        add(L" observed="); add(choice(t->vote)); add(L"\r\n");
    }
}
