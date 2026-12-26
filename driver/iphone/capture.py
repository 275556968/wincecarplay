"""Read standard USB configuration descriptors for the connected Apple phone only.
No string descriptors, serial numbers, device changes or user data.
"""
import ctypes as ct
from ctypes import wintypes as wt
import struct
import json
import subprocess
from pathlib import Path
import uuid

VID=0x05ac
PID=0x12a8

def read_phone():
    # Only pass the parent hub and the physical port, never the phone's instance ID.
    ps=r"""
    $ErrorActionPreference='Stop'
    $phones=@(Get-PnpDevice -PresentOnly -InstanceId 'USB\VID_05AC&PID_12A8\*' -ErrorAction SilentlyContinue)
    if($phones.Count -ne 1) {throw 'Connect just the target iPhone (05ac:12a8)'}
    $p=$phones[0]
    $port=(Get-PnpDeviceProperty -InstanceId $p.InstanceId -KeyName DEVPKEY_Device_Address).Data
    $hub=(Get-PnpDeviceProperty -InstanceId $p.InstanceId -KeyName DEVPKEY_Device_Parent).Data
    @{port=$port;hub=$hub} | ConvertTo-Json -Compress
    """
    target=json.loads(subprocess.check_output(["powershell.exe","-NoProfile","-NonInteractive","-Command",ps],text=True))
    port=target["port"]
    if not 0<port<256: raise ValueError("Unexpected hub port")
    cm=ct.WinDLL("cfgmgr32")
    guid=ct.create_string_buffer(uuid.UUID("f18a0e88-c30c-11d0-8815-00a0c906bed8").bytes_le)
    path=ct.create_unicode_buffer(4096)
    rc=cm.CM_Get_Device_Interface_ListW(guid,ct.c_wchar_p(target["hub"]),path,len(path),0)
    if rc or not path.value: raise RuntimeError(f"Parent hub lookup failed: {rc}")
    kernel=ct.WinDLL("kernel32",use_last_error=True)
    kernel.CreateFileW.argtypes=[wt.LPCWSTR,wt.DWORD,wt.DWORD,ct.c_void_p,wt.DWORD,wt.DWORD,wt.HANDLE]
    kernel.CreateFileW.restype=wt.HANDLE
    kernel.CloseHandle.argtypes=[wt.HANDLE]
    kernel.DeviceIoControl.argtypes=[wt.HANDLE,wt.DWORD,ct.c_void_p,wt.DWORD,ct.c_void_p,wt.DWORD,ct.POINTER(wt.DWORD),ct.c_void_p]
    handle=kernel.CreateFileW(path.value,0,3,None,3,0,None)
    if handle==ct.c_void_p(-1).value: raise ct.WinError(ct.get_last_error())
    def query(code,request,size):
        buf=ct.create_string_buffer(request,size)
        used=wt.DWORD()
        if not kernel.DeviceIoControl(handle,code,buf,size,buf,size,ct.byref(used),None):
            raise ct.WinError(ct.get_last_error())
        return buf.raw[:used.value]
    def info():
        r=query(0x220448,struct.pack('<I',port),4096) # GET_NODE_CONNECTION_INFORMATION_EX
        if len(r)<23 or r[4:6]!=b'\x12\x01' or struct.unpack_from('<HH',r,12)!=(VID,PID):
            raise ValueError("Target changed or descriptor unavailable")
        return r[21],r[22]
    def config(index,n):
        # GET_DESCRIPTOR (configuration) through the hub, never SET_CONFIGURATION.
        r=query(0x220410,struct.pack('<IBBHHH',port,0x80,6,0x200+index,0,n),12+n)[12:]
        if len(r)!=n or r[:2]!=b'\x09\x02': raise ValueError("Short configuration")
        return r
    try:
        count,active=info()
        if not 1<=count<=16: raise ValueError("Unexpected configuration count")
        result=dict(vid=VID,pid=PID,windows_active=active,configurations=[])
        for i in range(count):
            if info()!=(count,active): raise ValueError("Connection changed")
            head=config(i,9)
            n=struct.unpack_from('<H',head,2)[0]
            if not 9<=n<=16384: raise ValueError("Invalid configuration size")
            full=config(i,n)
            if full[:9]!=head: raise ValueError("Inconsistent configuration")
            result["configurations"].append(full.hex())
        if info()!=(count,active): raise ValueError("Connection changed")
        return result
    finally:
        kernel.CloseHandle(handle)

if __name__=="__main__":
    phone=read_phone()
    target=Path(__file__).resolve().parents[2]/"reports/A4L"
    target.mkdir(parents=True,exist_ok=True)
    for i in range(1,100):
        dst=target/f"iphone_usb_{i:02}.json"
        if not dst.exists(): break
    with dst.open("x",encoding="utf8") as f:
        json.dump(phone,f,indent=2)
    print(dst,"active",phone["windows_active"])
    for cfg in phone["configurations"]:
        b=bytes.fromhex(cfg)
        print("Configuration",b[5],"bytes",len(b),"interfaces",b[4])
        while b:
            if len(b)<2 or not 2<=b[0]<=len(b): raise ValueError("invalid descriptor")
            if b[1]==4: print("  IF",b[2],"alt",b[3],b[5:8].hex(" "))
            if b[1]==5: print("    endpoint",hex(b[2]),"kind",b[3]&3,"max",int.from_bytes(b[4:6],"little"))
            b=b[b[0]:]
