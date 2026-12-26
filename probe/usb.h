static C upper(C c) { return c>='a' && c<='z' ? c-32 : c; }
static int usb_path(const C *s,U size) {
    const C *root=L"\\USB DISK\\CEPROBE\\";
    U i=0;
    while(root[i]) {
        if(i>=size || upper(s[i])!=root[i]) return 0;
        i++;
    }
    return i==size;
}
