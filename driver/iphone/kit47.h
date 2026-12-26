// One explicit service request over the already validated TLS session.
// 4.7 never connects. 4.8 validates TLS on this one offer only.
// Never expose the port or try fallback service names.
#define KIT_SERVICE "com.apple.carkit.service"
static U build_kit47(B *buf,U cap) {
    U pos=4;
    if(!xml_start_plist(buf,cap,&pos) ||
       !xml_kv_str(buf,cap,&pos,"Label","CEProbe") ||
       !xml_kv_str(buf,cap,&pos,"Request","StartService") ||
       !xml_kv_str(buf,cap,&pos,"Service",KIT_SERVICE) ||
       !xml_append(buf,cap,&pos,"</dict></plist>")) return 0;
    return finalize_plist(buf,pos);
}
// 1 valid offer, 2 InvalidService, 3 ServiceLimit, 4 denied, 5 other
// device error, 6 malformed/unsupported reply, 7 binary plist, 8 I/O.
static U kit_reply47(const B *p,U n,volatile U *ssl
#ifdef KTLS48
                      ,U *port
#endif
) {
    const B *end=p+n;
    U seen=0,error=0,mode=0;
    if(xml_lit(&p,end,"bplist00")) return 7;
    if(xml_lit(&p,end,"<?xml ")) {
        while(p<end && *p!='?') p++;
        if(!xml_lit(&p,end,"?>")) return 6;
    }
    if(xml_lit(&p,end,"<!DOCTYPE plist ")) {
        while(p<end && *p!='>' && *p!='<' && *p!='[') p++;
        if(!xml_lit(&p,end,">")) return 6;
    }
    if(!xml_lit(&p,end,"<plist version=\"1.0\">") || !xml_lit(&p,end,"<dict>")) return 6;
    while(!xml_lit(&p,end,"</dict>")) {
        const B *k,*v;
        U kl,vl,bit;
        if(!xml_read_tag_text(&p,end,"<key>","</key>",&k,&kl)) return 6;
        if(xml_eq(k,kl,"Port")) {
            bit=1;
            if(!xml_read_tag_text(&p,end,"<integer>","</integer>",&v,&vl) || !vl || vl>5) return 6;
            U num=0;
            for(U i=0;i<vl;i++) {
                if(v[i]<'0' || v[i]>'9') return 6;
                num=num*10+v[i]-'0';
            }
            if(!num || num>65535) return 6;
#ifdef KTLS48
            *port=num;
#endif
        } else if(xml_eq(k,kl,"EnableServiceSSL")) {
            bit=2;
            if(xml_lit(&p,end,"<true/>") || xml_lit(&p,end,"<true />")) mode=2;
            else if(xml_lit(&p,end,"<false/>") || xml_lit(&p,end,"<false />")) mode=1;
            else return 6;
        } else {
            if(!xml_read_tag_text(&p,end,"<string>","</string>",&v,&vl)) return 6;
            if(xml_eq(k,kl,"Request") && xml_eq(v,vl,"StartService")) bit=4;
            else if(xml_eq(k,kl,"Service") && xml_eq(v,vl,KIT_SERVICE)) bit=8;
            else if(xml_eq(k,kl,"Error") && vl) {
                bit=16;
                error=xml_eq(v,vl,"InvalidService")?2:
                      xml_eq(v,vl,"ServiceLimit")?3:
                      (xml_eq(v,vl,"ServiceProhibited") || xml_eq(v,vl,"AccessDenied"))?4:5;
            } else return 6;
        }
        if(seen&bit) return 6;
        seen|=bit;
    }
    if(!xml_lit(&p,end,"</plist>")) return 6;
    xml_skip_ws(&p,end);
    if(p!=end || !(seen&4)) return 6;
    if(error) return (seen&1)?6:error;
    if(!(seen&1)) return 6;
    *ssl=mode;
    return 1;
}
static U service47(Pair46Work *w) {
    LinkState *s=w->mux.s;
    U begin=GetTickCount(),n=0;
    s->after.step=19;
    s->kitResult=8;
    U len=build_kit47(w->body,P46_BODY_MAX);
    U rc=len?tls46_send_all(w,w->body,len):4;
    if(!rc) {
        s->kitSent=1;
        rc=tls46_recv_plist(w,&n);
        if(!rc) {
            s->kitBytes=n;
#ifdef KTLS48
            U port=0;
            s->kitResult=kit_reply47(w->body,n,&s->kitSSL,&port);
            s->kitMs=GetTickCount()-begin;
            if(s->kitResult==1) {
                if(s->kitSSL!=2) s->svcResult=2;
                else if(!port || port==62078) s->svcResult=3;
                else if(!stopped16(s) && !*w->mux.cleanup) {
                    s->after.step=20;
                    rc=ktls48(w,port);
                }
            }
#else
            s->kitResult=kit_reply47(w->body,n,&s->kitSSL);
#endif
        }
    }
#ifdef KTLS48
    if(!s->kitBytes)
#endif
    s->kitMs=GetTickCount()-begin;
    s->after.step=18;
    return rc;
}
