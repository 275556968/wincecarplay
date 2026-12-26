static U get16link(const B *p) { return (p[0]<<8)|p[1]; }
static void put16link(B *p,U v) { p[0]=(B)(v>>8); p[1]=(B)v; }
static void put32link(B *p,U v) { put16link(p,v>>16); put16link(p+2,v); }

