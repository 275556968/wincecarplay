// Read exactly one public property. No general plist API, pairing or persistence.
static const char xml18[]=
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\"><dict><key>Label</key><string>CEProbe</string>"
    "<key>Request</key><string>GetValue</string>"
    "<key>Key</key><string>DevicePublicKey</string></dict></plist>";

// Decode in place. Ignore ASCII whitespace, require canonical padding.
static U decode40(B *buf,const B *end) {
    U acc=0,bits=0,count=0,pad=0;
    for(const B *p=buf;p<end;p++) {
        U c=*p,v;
        if(c==32 || c==9 || c==10 || c==13) continue;
        if(c=='=') { if(++pad>2) return 0; continue; }
        if(pad) return 0;
        if(c>='A' && c<='Z') v=c-'A';
        else if(c>='a' && c<='z') v=c-'a'+26;
        else if(c>='0' && c<='9') v=c-'0'+52;
        else if(c=='+') v=62;
        else if(c=='/') v=63;
        else return 0;
        acc=(acc<<6)|v;
        bits+=6;
        if(bits>=8) {
            bits-=8;
            buf[count++]=(B)(acc>>bits);
            acc&=(1u<<bits)-1;
        }
    }
    return !acc && bits==2*pad ? count:0;
}

// Bounded, definite-length DER. Only inspect the RSA public-key shape.
static const B *element40(const B **at,const B *end,B tag) {
    const B *p=*at;
    if(end-p<2 || *p++!=tag) return 0;
    U len=*p++;
    if(len>=128) {
        U n=len-128;
        if(!n || n>2 || (U)(end-p)<n || !*p) return 0;
        len=*p++;
        if(n==2) len=(len<<8)|*p++;
        if(len<128) return 0;
    }
    if(!len || len>(U)(end-p)) return 0;
    *at=p;
    return p+len;
}
static U modulus40(const B *p,const B *end,U format) {
    if(element40(&p,end,0x30)!=end) return 0;
    if(format==2) {
        static const B rsa[]={0x30,13,6,9,0x2a,0x86,0x48,0x86,0xf7,13,1,1,1,5,0};
        if((U)(end-p)<sizeof(rsa)) return 0;
        for(U j=0;j<sizeof(rsa);j++) if(*p++!=rsa[j]) return 0;
        if(element40(&p,end,3)!=end || *p++ || element40(&p,end,0x30)!=end) return 0;
    }
    const B *modEnd=element40(&p,end,2);
    if(!modEnd || modEnd-p<2 || *p++ || !(*p&128) || !(modEnd[-1]&1)) return 0;
    U bits=(U)(modEnd-p)*8;
    if(bits!=1024 && bits!=2048 && bits!=3072 && bits!=4096) return 0;
    p=modEnd;
    if(element40(&p,end,2)!=end || end-p>4 || (*p&128) ||
       (!*p && (end-p<2 || !(p[1]&128)))) return 0;
    U exponent=0;
    while(p<end) exponent=(exponent<<8)|*p++;
    return exponent>=3 && (exponent&1) ? bits:0;
}
static U classify40(B *buf,U n,LinkState *s) {
    const B *p=buf,*end=p+n,*value=0,*limit=0;
    if(token18(&p,end,"bplist00")) return 8;
    if(token18(&p,end,"<?xml ")) {
        while(p<end && *p!='?') p++;
        if(!token18(&p,end,"?>")) return 4;
    }
    if(token18(&p,end,"<!DOCTYPE plist ")) {
        while(p<end && *p!='>' && *p!='<' && *p!='[') p++;
        if(!token18(&p,end,">")) return 4;
    }
    if(!token18(&p,end,"<plist version=\"1.0\">") || !token18(&p,end,"<dict>")) return 4;
    U fields=0;
    while(!token18(&p,end,"</dict>")) {
        if(token18(&p,end,"<key>Error</key>")) return 6;
        if(token18(&p,end,"<key>Request</key>")) {
            if(fields&1 || !token18(&p,end,"<string>GetValue</string>")) return 4;
            fields|=1;
        } else if(token18(&p,end,"<key>Key</key>")) {
            if(fields&2 || !token18(&p,end,"<string>DevicePublicKey</string>")) return 4;
            fields|=2;
        } else if(token18(&p,end,"<key>Value</key>")) {
            if(fields&4) return 4;
            if(!token18(&p,end,"<data>")) return 5;
            value=p;
            while(p<end && *p!='<') p++;
            limit=p;
            if(!token18(&p,end,"</data>")) return 4;
            fields|=4;
        } else return 4;
    }
    if((fields&5)!=5 || !token18(&p,end,"</plist>") || !token18(&p,end,"") || p!=end) return 4;
    B *pem=buf+(value-buf);
    U size=decode40(pem,limit);
    if(!size) return 5;
    if(!pem[size-1]) size--; // optional C terminator inside plist Data
    p=pem; end=p+size;
    U format=token18(&p,end,"-----BEGIN RSA PUBLIC KEY-----")?1:
             token18(&p,end,"-----BEGIN PUBLIC KEY-----")?2:0;
    if(!format) return 5;
    B *der=buf+(p-buf);
    while(p<end && *p!='-') p++;
    limit=p;
    if(!token18(&p,end,format==1?"-----END RSA PUBLIC KEY-----":"-----END PUBLIC KEY-----") ||
       !token18(&p,end,"") || p!=end) return 5;
    U bytes=decode40(der,limit);
    U bits=modulus40(der,der+bytes,format);
    if(!bits) return 5;
    s->keyFormat=format;
    s->keyBits=bits;
    return 1;
}
