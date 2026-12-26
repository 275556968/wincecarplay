"""Offline ARM + cryptography + pyOpenSSL TLS 1.2 verification for CEProbe 4.6."""
from pathlib import Path
from datetime import datetime, timedelta, timezone
import plistlib
import struct
import sys
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtensionOID, NameOID
import pefile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from arm_model import execute
import driver.iphone.test_live as tl
from driver.iphone.mock17 import header, tcp
from driver.iphone.mock22 import MAPPING, RX, Receive
from driver.iphone.pair_check import assess
from driver.iphone.test_driver import API, END, SCRATCH, STACK, Pair, rawdata
from driver.iphone.tls_memory import SSL, crypto

NCM65_PHONE_IP = bytes.fromhex("fe800000000000000000000000000001")
NCM65_LOCAL_IP = bytes.fromhex("fe800000000000000000000000000002")
NCM65_PHONE_MAC = bytes.fromhex("aabbccddee01")
NCM65_LOCAL_MAC = bytes.fromhex("020000000002")

def ncm65_checksum(src, dst, nxt, data):
    total = sum(struct.unpack("!8H", src)) + sum(struct.unpack("!8H", dst))
    total += (len(data) >> 16) + (len(data) & 0xFFFF) + nxt
    if len(data) & 1:
        data += b"\0"
    total += sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF

def ncm65_block(eth):
    nth = struct.pack("<4sHHHH", b"NCMH", 12, 0, 30 + len(eth), 12)
    ndp = struct.pack("<4sHHHH", b"NCM0", 16, 0, 30, len(eth)) + b"\0\0\0\0"
    return nth + ndp + b"\0\0" + eth

def ncm65_ns():
    dst6 = bytes.fromhex("3333ff000002")
    eth = dst6 + NCM65_PHONE_MAC + b"\x86\xdd"
    icmp = struct.pack(">BBHI", 135, 0, 0, 0) + NCM65_LOCAL_IP
    icmp += struct.pack(">BB", 2, 1) + NCM65_PHONE_MAC
    icmp = icmp[:2] + struct.pack(">H", ncm65_checksum(NCM65_PHONE_IP, bytes.fromhex("ff0200000000000000000001ff000002"), 58, icmp)) + icmp[4:]
    ip = struct.pack(">IHBB", 6 << 28, len(icmp), 58, 255) + NCM65_PHONE_IP + bytes.fromhex("ff0200000000000000000001ff000002")
    return ncm65_block(eth + ip + icmp)

def ncm65_syn(dst=NCM65_LOCAL_IP, flags=2):
    eth = NCM65_LOCAL_MAC + NCM65_PHONE_MAC + b"\x86\xdd"
    tcp = struct.pack(">HHIIBBHHH", 49152, 7000, 1000, 0, 5 << 4, flags, 65535, 0, 0)
    tcp = tcp[:16] + struct.pack(">H", ncm65_checksum(NCM65_PHONE_IP, dst, 6, tcp)) + tcp[18:]
    ip = struct.pack(">IHBB", 6 << 28, len(tcp), 6, 64) + NCM65_PHONE_IP + dst
    return ncm65_block(eth + ip + tcp)

def ncm65_mdns_query(name="_airplay._tcp.local", qtype=12):
    mdns_dst = bytes.fromhex("ff0200000000000000000000000000fb")
    eth = bytes.fromhex("3333000000fb") + NCM65_PHONE_MAC + b"\x86\xdd"
    qname = b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split(".")) + b"\0"
    dns = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + qname + struct.pack(">HH", qtype, 1)
    udp = struct.pack(">HHHH", 5353, 5353, 8 + len(dns), 0) + dns
    udp = udp[:6] + struct.pack(">H", ncm65_checksum(NCM65_PHONE_IP, mdns_dst, 17, udp)) + udp[8:]
    ip = struct.pack(">IHBB", 6 << 28, len(udp), 17, 255) + NCM65_PHONE_IP + mdns_dst
    return ncm65_block(eth + ip + udp)

def ncm65_mdns_query_raop():
    return ncm65_mdns_query("_raop._tcp.local", 33)

def ncm65_na_phone():
    eth = NCM65_LOCAL_MAC + NCM65_PHONE_MAC + b"\x86\xdd"
    icmp = struct.pack(">BBHI", 136, 0, 0, 0x60000000) + NCM65_PHONE_IP
    icmp += struct.pack(">BB", 2, 1) + NCM65_PHONE_MAC
    icmp = icmp[:2] + struct.pack(">H", ncm65_checksum(NCM65_PHONE_IP, NCM65_LOCAL_IP, 58, icmp)) + icmp[4:]
    ip = struct.pack(">IHBB", 6 << 28, len(icmp), 58, 255) + NCM65_PHONE_IP + NCM65_LOCAL_IP
    return ncm65_block(eth + ip + icmp)

def ncm65_echo_reply_phone():
    eth = NCM65_LOCAL_MAC + NCM65_PHONE_MAC + b"\x86\xdd"
    icmp = struct.pack(">BBHHH", 129, 0, 0, 0x1234, 1) + b"CEProbe!"
    icmp = icmp[:2] + struct.pack(">H", ncm65_checksum(NCM65_PHONE_IP, NCM65_LOCAL_IP, 58, icmp)) + icmp[4:]
    ip = struct.pack(">IHBB", 6 << 28, len(icmp), 58, 64) + NCM65_PHONE_IP + NCM65_LOCAL_IP
    return ncm65_block(eth + ip + icmp)

def ncm65_tcp_info_request():
    req = b"GET /info RTSP/1.0\r\nCSeq: 1\r\n\r\n"
    eth = NCM65_LOCAL_MAC + NCM65_PHONE_MAC + b"\x86\xdd"
    tcp = struct.pack(">HHIIBBHHH", 49152, 7000, 1001, 0x12345679, 5 << 4, 0x18, 65535, 0, 0) + req
    tcp = tcp[:16] + struct.pack(">H", ncm65_checksum(NCM65_PHONE_IP, NCM65_LOCAL_IP, 6, tcp)) + tcp[18:]
    ip = struct.pack(">IHBB", 6 << 28, len(tcp), 6, 64) + NCM65_PHONE_IP + NCM65_LOCAL_IP
    return ncm65_block(eth + ip + tcp)

def ncm65_validate_out(payload):
    assert payload[:4] == b"NCMH" and payload[12:16] == b"NCM0", payload[:16]
    total = struct.unpack_from("<H", payload, 8)[0]
    at, flen = struct.unpack_from("<HH", payload, 20)
    assert total == len(payload) and at + flen <= len(payload)
    eth = payload[at:at + flen]
    if eth[12:14] != b"\x86\xdd":
        return
    ip = eth[14:]
    plen = struct.unpack_from(">H", ip, 4)[0]
    assert len(eth) == 14 + 40 + plen, (len(eth), plen)
    if ip[6] == 6:
        tcp = ip[40:]
        assert len(tcp) == plen and plen >= 20, (len(tcp), plen)
        assert ncm65_checksum(ip[8:24], ip[24:40], 6, tcp) == 0, "bad TCP checksum"
        return
    if ip[6] != 58:
        return
    ic = ip[40:]
    t = ic[0]
    expected = {135: 32, 136: 32, 128: 16, 129: 16}[t]
    assert len(ic) == expected, (t, len(ic), expected)
    assert ncm65_checksum(ip[8:24], ip[24:40], 58, ic) == 0, (t, "bad checksum")

SD639_STAGE = Path(sys.argv[sys.argv.index("--sd639")+1]).resolve() if "--sd639" in sys.argv else None
SD640_STAGE = Path(sys.argv[sys.argv.index("--sd640")+1]).resolve() if "--sd640" in sys.argv else None
SD641_STAGE = Path(sys.argv[sys.argv.index("--sd641")+1]).resolve() if "--sd641" in sys.argv else None
SD642_STAGE = Path(sys.argv[sys.argv.index("--sd642")+1]).resolve() if "--sd642" in sys.argv else None
SD643_STAGE = Path(sys.argv[sys.argv.index("--sd643")+1]).resolve() if "--sd643" in sys.argv else None
SD644_STAGE = Path(sys.argv[sys.argv.index("--sd644")+1]).resolve() if "--sd644" in sys.argv else None
SD645_STAGE = Path(sys.argv[sys.argv.index("--sd645")+1]).resolve() if "--sd645" in sys.argv else None
SD646_STAGE = Path(sys.argv[sys.argv.index("--sd646")+1]).resolve() if "--sd646" in sys.argv else None
SD647_STAGE = Path(sys.argv[sys.argv.index("--sd647")+1]).resolve() if "--sd647" in sys.argv else None
SD648_STAGE = Path(sys.argv[sys.argv.index("--sd648")+1]).resolve() if "--sd648" in sys.argv else None
SD649_STAGE = Path(sys.argv[sys.argv.index("--sd649")+1]).resolve() if "--sd649" in sys.argv else None
SD650_STAGE = Path(sys.argv[sys.argv.index("--sd650")+1]).resolve() if "--sd650" in sys.argv else None
SD651_STAGE = Path(sys.argv[sys.argv.index("--sd651")+1]).resolve() if "--sd651" in sys.argv else None
SD652_STAGE = Path(sys.argv[sys.argv.index("--sd652")+1]).resolve() if "--sd652" in sys.argv else None
SD653_STAGE = Path(sys.argv[sys.argv.index("--sd653")+1]).resolve() if "--sd653" in sys.argv else None
SD654_STAGE = Path(sys.argv[sys.argv.index("--sd654")+1]).resolve() if "--sd654" in sys.argv else None
SD655_STAGE = Path(sys.argv[sys.argv.index("--sd655")+1]).resolve() if "--sd655" in sys.argv else None
SD656_STAGE = Path(sys.argv[sys.argv.index("--sd656")+1]).resolve() if "--sd656" in sys.argv else None
SD657_STAGE = Path(sys.argv[sys.argv.index("--sd657")+1]).resolve() if "--sd657" in sys.argv else None
SD658_STAGE = Path(sys.argv[sys.argv.index("--sd658")+1]).resolve() if "--sd658" in sys.argv else None
SD659_STAGE = Path(sys.argv[sys.argv.index("--sd659")+1]).resolve() if "--sd659" in sys.argv else None
SD660_STAGE = Path(sys.argv[sys.argv.index("--sd660")+1]).resolve() if "--sd660" in sys.argv else None
SD661_STAGE = Path(sys.argv[sys.argv.index("--sd661")+1]).resolve() if "--sd661" in sys.argv else None
SD662_STAGE = Path(sys.argv[sys.argv.index("--sd662")+1]).resolve() if "--sd662" in sys.argv else None
SD663_STAGE = Path(sys.argv[sys.argv.index("--sd663")+1]).resolve() if "--sd663" in sys.argv else None
SD664_STAGE = Path(sys.argv[sys.argv.index("--sd664")+1]).resolve() if "--sd664" in sys.argv else None
SD665_STAGE = Path(sys.argv[sys.argv.index("--sd665")+1]).resolve() if "--sd665" in sys.argv else None
SD666_STAGE = Path(sys.argv[sys.argv.index("--sd666")+1]).resolve() if "--sd666" in sys.argv else None
SD667_STAGE = Path(sys.argv[sys.argv.index("--sd667")+1]).resolve() if "--sd667" in sys.argv else None
SD668_STAGE = Path(sys.argv[sys.argv.index("--sd668")+1]).resolve() if "--sd668" in sys.argv else None
if sum(x is not None for x in (SD639_STAGE, SD640_STAGE, SD641_STAGE, SD642_STAGE, SD643_STAGE, SD644_STAGE, SD645_STAGE, SD646_STAGE, SD647_STAGE, SD648_STAGE, SD649_STAGE, SD650_STAGE, SD651_STAGE, SD652_STAGE, SD653_STAGE, SD654_STAGE, SD655_STAGE, SD656_STAGE, SD657_STAGE, SD658_STAGE, SD659_STAGE, SD660_STAGE, SD661_STAGE, SD662_STAGE, SD663_STAGE, SD664_STAGE, SD665_STAGE, SD666_STAGE, SD667_STAGE, SD668_STAGE)) > 1:
    raise SystemExit("Choose one SD stage")
SD_STAGE = SD668_STAGE or SD667_STAGE or SD666_STAGE or SD665_STAGE or SD664_STAGE or SD663_STAGE or SD662_STAGE or SD661_STAGE or SD660_STAGE or SD659_STAGE or SD658_STAGE or SD657_STAGE or SD656_STAGE or SD655_STAGE or SD654_STAGE or SD653_STAGE or SD652_STAGE or SD651_STAGE or SD650_STAGE or SD649_STAGE or SD648_STAGE or SD647_STAGE or SD646_STAGE or SD645_STAGE or SD644_STAGE or SD643_STAGE or SD642_STAGE or SD641_STAGE or SD640_STAGE or SD639_STAGE
NEXT668 = SD668_STAGE is not None
NEXT667 = NEXT668 or SD667_STAGE is not None
NEXT666 = NEXT667 or SD666_STAGE is not None
NEXT665 = NEXT666 or SD665_STAGE is not None
NEXT664 = NEXT665 or SD664_STAGE is not None
NEXT663 = NEXT664 or SD663_STAGE is not None
NEXT662 = NEXT663 or SD662_STAGE is not None
NEXT661 = NEXT662 or SD661_STAGE is not None
NEXT660 = NEXT661 or SD660_STAGE is not None
NEXT659 = NEXT660 or SD659_STAGE is not None
NEXT658 = NEXT659 or SD658_STAGE is not None
NEXT657 = NEXT658 or SD657_STAGE is not None
NEXT656 = NEXT657 or SD656_STAGE is not None
NEXT655 = NEXT656 or SD655_STAGE is not None
NEXT654 = NEXT655 or SD654_STAGE is not None
NEXT653 = NEXT654 or SD653_STAGE is not None
NEXT652 = NEXT653 or SD652_STAGE is not None
NEXT651 = "--next651" in sys.argv or SD651_STAGE is not None or NEXT652
NEXT650 = "--next650" in sys.argv or SD650_STAGE is not None or NEXT651
NEXT649 = "--next649" in sys.argv or SD649_STAGE is not None or NEXT650
NEXT648 = "--next648" in sys.argv or SD648_STAGE is not None or NEXT649
NEXT647 = "--next647" in sys.argv or SD647_STAGE is not None or NEXT648
NEXT646 = "--next646" in sys.argv or SD646_STAGE is not None or NEXT647
NEXT645 = "--next645" in sys.argv or SD645_STAGE is not None or NEXT646
NEXT644 = "--next644" in sys.argv or SD644_STAGE is not None or NEXT645
NEXT643 = "--next643" in sys.argv or SD643_STAGE is not None
NEXT642 = "--next642" in sys.argv or SD642_STAGE is not None
NEXT641 = "--next641" in sys.argv or SD641_STAGE is not None
NEXT64X = NEXT641 or NEXT642 or NEXT643 or NEXT644
NEXT640 = "--next640" in sys.argv or SD640_STAGE is not None or NEXT64X
NEXT637 = "--next637" in sys.argv or NEXT640 or SD_STAGE is not None
if NEXT637:
    from driver.iphone.mock637 import Peer637, DATA as DATA637, LOCAL as LOCAL637, LOCAL647
NEXT629 = "--next629" in sys.argv or NEXT637
NEXT628 = "--next628" in sys.argv or NEXT629
NEXT627 = "--next627" in sys.argv or NEXT628
NEXT626 = "--next626" in sys.argv or NEXT627
NEXT625 = "--next625" in sys.argv or NEXT626
NEXT624 = "--next624" in sys.argv or NEXT625
NEXT623 = "--next623" in sys.argv or NEXT624
NEXT622 = "--next622" in sys.argv or NEXT623
NEXT621 = "--next621" in sys.argv or NEXT622
if NEXT621 and "--mode-b" in sys.argv:
    raise SystemExit("6.21–6.29 use a single run")
NEXT620 = "--next620" in sys.argv or NEXT621
NEXT619 = "--next619" in sys.argv or NEXT620
if NEXT619 and not NEXT620 and "--mode-b" in sys.argv:
    raise SystemExit("6.19 uses a single run")
NEXT618 = "--next618" in sys.argv or NEXT619
NEXT617 = "--next617" in sys.argv or NEXT618
MODE617 = 2 if "--mode-b" in sys.argv else 1
if MODE617 == 2 and not NEXT617:
    raise SystemExit("--mode-b requires --next617 or --next618")
# 6.17 varies the transport; 6.18 varies only the identification field.
NCM_DATA_IF = 4 if NEXT644 else 5 if NEXT637 else 3 if NEXT628 else 5 if NEXT618 or MODE617 == 2 else 3
NCM_UIF = 3 if NEXT644 else 4 if NEXT637 else 5 if NEXT618 and not NEXT620 and MODE617 == 2 else 3
MAC_SOURCE = 2 * MODE617 if NEXT620 else 2
NEXT616 = "--next616" in sys.argv or NEXT617
NEXT615 = "--next615" in sys.argv or NEXT616
NEXT614 = "--next614" in sys.argv or NEXT615
NEXT613 = "--next613" in sys.argv or NEXT614
NEXT612 = "--next612" in sys.argv or NEXT613
NEXT611 = "--next611" in sys.argv or NEXT612
NEXT610 = "--next610" in sys.argv or NEXT611
NEXT69 = "--next69" in sys.argv or NEXT610
NEXT68 = "--next68" in sys.argv or NEXT69
NEXT67 = "--next67" in sys.argv or NEXT68
NEXT66 = "--next66" in sys.argv or NEXT67
NEXT65 = "--next65" in sys.argv or NEXT66
NEXT64 = "--next64" in sys.argv or NEXT65
NEXT63 = "--next63" in sys.argv or NEXT64
NEXT62 = "--next62" in sys.argv or NEXT63
NEXT61 = "--next61" in sys.argv or NEXT62
NEXT60 = "--next60" in sys.argv or NEXT61
V1AUTH = "--v1auth59" in sys.argv or NEXT60
MFI = "--mfi55" in sys.argv or V1AUTH
V158 = "--v158" in sys.argv
CONTROL_VERSION = 1 if (V158 or V1AUTH) else 2
POWER = V158 or "--power57" in sys.argv
CAPS = POWER or "--caps56" in sys.argv
if CAPS and MFI:
    raise ValueError("Select only one build profile")
POST = "--post54" in sys.argv or MFI or CAPS
INIT = POST or "--init53" in sys.argv
DESC = INIT or "--desc52" in sys.argv
IDENT = DESC or "--ident51" in sys.argv
CSM = IDENT or "--csm50" in sys.argv
ISYN = CSM or "--isyn49" in sys.argv
KTLS = ISYN or "--ktls48" in sys.argv
KIT = KTLS or "--kit47" in sys.argv
DLL_46 = r"\Temp\IPUSB46.DLL"
HELPER_46 = "IPRUN46"
LAUNCHER_46 = "IPPAIR"
NAME_46 = "CEProbe_A4L_46_pair"
OPEN_46 = 0x46554950
DONE_46 = 0x46444E45
SIZE_46 = 5276
PRE_OFF = 2008 + 116
PRE_SIZE = 3152
STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B46)
OWNER_46 = "CEProbe46Owner"
LOAD = r"Drivers\USB\LoadClients"
TOP = LOAD + r"\1452_4776"
KEYS_46 = [
    TOP,
    TOP + r"\Default",
    TOP + r"\Default\Default",
    TOP + r"\Default\Default\CEProbeIP46",
]
if KIT:
    DLL_46 = r"\Temp\IPUSB47.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN47", "IPKIT"
    NAME_46 = "CEProbe_A4L_47_kit"
    OPEN_46, DONE_46, SIZE_46 = 0x47554950, 0x47444E45, 5296
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B47)
    OWNER_46 = "CEProbe47Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP47"
if KTLS:
    DLL_46 = r"\Temp\IPUSB48.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN48", "IPKTLS"
    NAME_46 = "CEProbe_A4L_48_ktls"
    OPEN_46, DONE_46, SIZE_46 = 0x48554950, 0x48444E45, 5340
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B48)
    OWNER_46 = "CEProbe48Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP48"
if ISYN:
    DLL_46 = r"\Temp\IPUSB49.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN49", "IPISYN"
    NAME_46 = "CEProbe_A4L_49_isyn"
    OPEN_46, DONE_46, SIZE_46 = 0x49554950, 0x49444E45, 5388
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B49)
    OWNER_46 = "CEProbe49Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP49"
if CSM:
    DLL_46 = r"\Temp\IPUSB50.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN50", "IPICSM"
    NAME_46 = "CEProbe_A4L_50_csm"
    OPEN_46, DONE_46, SIZE_46 = 0x50554950, 0x50444E45, 5424
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B50)
    OWNER_46 = "CEProbe50Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP50"
if IDENT:
    DLL_46 = r"\Temp\IPUSB51.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN51", "IPIDEN"
    NAME_46 = "CEProbe_A4L_51_ident"
    OPEN_46, DONE_46, SIZE_46 = 0x51554950, 0x51444E45, 5476
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B51)
    OWNER_46 = "CEProbe51Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP51"
if DESC:
    DLL_46 = r"\Temp\IPUSB52.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN52", "IPDESC"
    NAME_46 = "CEProbe_A4L_52_desc"
    OPEN_46, DONE_46, SIZE_46 = 0x52554950, 0x52444E45, 5476
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B52)
    OWNER_46 = "CEProbe52Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP52"
if INIT:
    DLL_46 = r"\Temp\IPUSB53.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN53", "IPINIT"
    NAME_46 = "CEProbe_A4L_53_init"
    OPEN_46, DONE_46, SIZE_46 = 0x53554950, 0x53444E45, 5476
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B53)
    OWNER_46 = "CEProbe53Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP53"
if POST:
    DLL_46 = r"\Temp\IPUSB54.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN54", "IPPOST"
    NAME_46 = "CEProbe_A4L_54_post"
    OPEN_46, DONE_46, SIZE_46 = 0x54554950, 0x54444E45, 5476
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B54)
    OWNER_46 = "CEProbe54Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP54"
if MFI:
    DLL_46 = r"\Temp\IPUSB55.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN55", "IPMFI"
    NAME_46 = "CEProbe_A4L_55_mfi"
    OPEN_46, DONE_46, SIZE_46 = 0x35554950, 0x35444E45, 9648
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B55)
    OWNER_46 = "CEProbe55Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP55"
if V1AUTH:
    DLL_46 = r"\Temp\IPUSB59.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN59", "IPDAUTH"
    NAME_46 = "CEProbe_A4L_59_auth"
    OPEN_46, DONE_46, SIZE_46 = 0x59554950, 0x59444E45, 9648
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B59)
    OWNER_46 = "CEProbe59Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP59"
if NEXT60:
    DLL_46 = r"\Temp\IPUSB60.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN60", "IPNEXT"
    NAME_46 = "CEProbe_A4L_60_post"
    OPEN_46, DONE_46, SIZE_46 = 0x60554950, 0x60444E45, 9692
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B60)
    OWNER_46 = "CEProbe60Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP60"
if NEXT61:
    DLL_46 = r"\Temp\IPUSB61.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN61", "IPNEXT61"
    NAME_46 = "CEProbe_A4L_61_reject"
    OPEN_46, DONE_46, SIZE_46 = 0x61554950, 0x61444E45, 9700
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B61)
    OWNER_46 = "CEProbe61Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP61"
if NEXT62:
    DLL_46 = r"\Temp\IPUSB62.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN62", "IPAVAIL"
    NAME_46 = "CEProbe_A4L_62_avail"
    OPEN_46, DONE_46, SIZE_46 = 0x62554950, 0x62444E45, 9720
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B62)
    OWNER_46 = "CEProbe62Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP62"
if NEXT63:
    DLL_46 = r"\Temp\IPUSB63.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN63", "IPTRACE"
    NAME_46 = "CEProbe_A4L_63_trace"
    OPEN_46, DONE_46, SIZE_46 = 0x63554950, 0x63444E45, 9796
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B63)
    OWNER_46 = "CEProbe63Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP63"
if NEXT64:
    DLL_46 = r"\Temp\IPUSB64.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN64", "IPSTART"
    NAME_46 = "CEProbe_A4L_64_start"
    OPEN_46, DONE_46, SIZE_46 = 0x64554950, 0x64444E45, 9848
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B64)
    OWNER_46 = "CEProbe64Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP64"
if NEXT65:
    DLL_46 = r"\Temp\IPUSB65.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN65", "IPNET65"
    NAME_46 = "CEProbe_A4L_65_ncm"
    OPEN_46, DONE_46, SIZE_46 = 0x65554950, 0x65444E45, 9880
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B65)
    OWNER_46 = "CEProbe65Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP65"
if NEXT66:
    DLL_46 = r"\Temp\IPUSB66.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN66", "IPMDNS"
    NAME_46 = "CEProbe_A4L_66_mdns"
    OPEN_46, DONE_46, SIZE_46 = 0x66554950, 0x66444E45, 9904
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B66)
    OWNER_46 = "CEProbe66Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP66"
if NEXT67:
    DLL_46 = r"\Temp\IPUSB67.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN67", "IPBONJ"
    NAME_46 = "CEProbe_A4L_67_bonjour"
    OPEN_46, DONE_46, SIZE_46 = 0x67554950, 0x67444E45, 9936
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B67)
    OWNER_46 = "CEProbe67Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP67"
if NEXT68:
    DLL_46 = r"\Temp\IPUSB68.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN68", "IPSERV"
    NAME_46 = "CEProbe_A4L_68_serv"
    OPEN_46, DONE_46, SIZE_46 = 0x68554950, 0x68444E45, 9956
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B68)
    OWNER_46 = "CEProbe68Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP68"
if NEXT69:
    DLL_46 = r"\Temp\IPUSB69.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN69", "IPANNOUN"
    NAME_46 = "CEProbe_A4L_69_ann"
    OPEN_46, DONE_46, SIZE_46 = 0x69554950, 0x69444E45, 9960
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B69)
    OWNER_46 = "CEProbe69Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP69"
if NEXT610:
    DLL_46 = r"\Temp\IPUSB610.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN610", "IPPING"
    NAME_46 = "CEProbe_A4L_610_ping"
    OPEN_46, DONE_46, SIZE_46 = 0x6A554950, 0x6A444E45, 9976
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B0A)
    OWNER_46 = "CEProbe610Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP610"
if NEXT611:
    DLL_46 = r"\Temp\IPUSB611.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN611", "IPNAFIX"
    NAME_46 = "CEProbe_A4L_611_nafix"
    OPEN_46, DONE_46, SIZE_46 = 0x6B554950, 0x6B444E45, 9976
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B0B)
    OWNER_46 = "CEProbe611Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP611"
if NEXT612:
    DLL_46 = r"\Temp\IPUSB612.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN612", "IPRESEND"
    NAME_46 = "CEProbe_A4L_612_retry"
    OPEN_46, DONE_46, SIZE_46 = 0x6C554950, 0x6C444E45, 9980
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B0C)
    OWNER_46 = "CEProbe612Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP612"
if NEXT613:
    DLL_46 = r"\Temp\IPUSB613.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN613", "IPTIMER"
    NAME_46 = "CEProbe_A4L_613_timer"
    OPEN_46, DONE_46, SIZE_46 = 0x6D554950, 0x6D444E45, 9980
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B0D)
    OWNER_46 = "CEProbe613Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP613"
if NEXT614:
    DLL_46 = r"\Temp\IPUSB614.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN614", "IPRTSP"
    NAME_46 = "CEProbe_A4L_614_rtsp"
    OPEN_46, DONE_46, SIZE_46 = 0x6E554950, 0x6E444E45, 9996
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B0E)
    OWNER_46 = "CEProbe614Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP614"
if NEXT615:
    DLL_46 = r"\Temp\IPUSB615.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN615", "IPNCM3"
    NAME_46 = "CEProbe_A4L_615_ncm3"
    OPEN_46, DONE_46, SIZE_46 = 0x6F554950, 0x6F444E45, 9996
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B0F)
    OWNER_46 = "CEProbe615Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP615"
if NEXT616:
    DLL_46 = r"\Temp\IPUSB616.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN616", "IPNCM16"
    NAME_46 = "CEProbe_A4L_616_pipe"
    OPEN_46, DONE_46, SIZE_46 = 0x70554950, 0x70444E45, 10008
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B10)
    OWNER_46 = "CEProbe616Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP616"
if NEXT629 and not NEXT637:
    DLL_46 = r"\Temp\IPUSB629.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN629", "IPNCM29"
    NAME_46 = "CEProbe_A4L_629_borrow"
    OPEN_46, DONE_46, SIZE_46 = 0x7D554950, 0x7D444E45, 10752
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B1D)
    OWNER_46 = "CEProbe629Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP629"
elif NEXT668:
    DLL_46 = r"\Temp\IPUSB668.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN668", "IPNCM668"
    NAME_46 = "CEProbe_A4L_668_startupstate"
    OPEN_46, DONE_46, SIZE_46 = 0xA3554950, 0xA3444E45, 16784
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36363805)
    OWNER_46 = "CEProbe668Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP668"
elif NEXT667:
    DLL_46 = r"\Temp\IPUSB667.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN667", "IPNCM667"
    NAME_46 = "CEProbe_A4L_667_m4trace"
    OPEN_46, DONE_46, SIZE_46 = 0xA2554950, 0xA2444E45, 16248
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36363705)
    OWNER_46 = "CEProbe667Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP667"
elif NEXT666:
    DLL_46 = r"\Temp\IPUSB666.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN666", "IPNCM666"
    NAME_46 = "CEProbe_A4L_666_starttrace"
    OPEN_46, DONE_46, SIZE_46 = 0xA1554950, 0xA1444E45, 16100
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36363605)
    OWNER_46 = "CEProbe666Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP666"
elif NEXT665:
    DLL_46 = r"\Temp\IPUSB665.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN665", "IPNCM665"
    NAME_46 = "CEProbe_A4L_665_asyncm3"
    OPEN_46, DONE_46, SIZE_46 = 0xA0554950, 0xA0444E45, 12708
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36363505)
    OWNER_46 = "CEProbe665Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP665"
elif NEXT664:
    DLL_46 = r"\Temp\IPUSB664.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN664", "IPNCM664"
    NAME_46 = "CEProbe_A4L_664_presrp"
    OPEN_46, DONE_46, SIZE_46 = 0x9F554950, 0x9F444E45, 12708
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36363405)
    OWNER_46 = "CEProbe664Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP664"
elif NEXT663:
    DLL_46 = r"\Temp\IPUSB663.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN663", "IPNCM663"
    NAME_46 = "CEProbe_A4L_663_postcls"
    OPEN_46, DONE_46, SIZE_46 = 0x9E554950, 0x9E444E45, 12708
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36363305)
    OWNER_46 = "CEProbe663Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP663"
elif NEXT662:
    DLL_46 = r"\Temp\IPUSB662.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN662", "IPNCM662"
    NAME_46 = "CEProbe_A4L_662_synwin"
    OPEN_46, DONE_46, SIZE_46 = 0x9E554950, 0x9E444E45, 12644
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36363205)
    OWNER_46 = "CEProbe662Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP662"
elif NEXT661:
    DLL_46 = r"\Temp\IPUSB661.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN661", "IPNCM661"
    NAME_46 = "CEProbe_A4L_661_nsdiag"
    OPEN_46, DONE_46, SIZE_46 = 0x9D554950, 0x9D444E45, 12580
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36363105)
    OWNER_46 = "CEProbe661Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP661"
elif NEXT660:
    DLL_46 = r"\Temp\IPUSB660.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN660", "IPNCM660"
    NAME_46 = "CEProbe_A4L_660_peerfirst"
    OPEN_46, DONE_46, SIZE_46 = 0x9C554950, 0x9C444E45, 12500
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36363005)
    OWNER_46 = "CEProbe660Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP660"
elif NEXT659:
    DLL_46 = r"\Temp\IPUSB659.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN659", "IPNCM659"
    NAME_46 = "CEProbe_A4L_659_single0x4301"
    OPEN_46, DONE_46, SIZE_46 = 0x9B554950, 0x9B444E45, 12388
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36353905)
    OWNER_46 = "CEProbe659Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP659"
elif NEXT658:
    DLL_46 = r"\Temp\IPUSB658.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN658", "IPNCM658"
    NAME_46 = "CEProbe_A4L_658_auth60"
    OPEN_46, DONE_46, SIZE_46 = 0x9A554950, 0x9A444E45, 12388
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36353805)
    OWNER_46 = "CEProbe658Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP658"
elif NEXT657:
    DLL_46 = r"\Temp\IPUSB657.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN657", "IPNCM657"
    NAME_46 = "CEProbe_A4L_657_livewnd"
    OPEN_46, DONE_46, SIZE_46 = 0x99554950, 0x99444E45, 12340
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36353705)
    OWNER_46 = "CEProbe657Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP657"
elif NEXT656:
    DLL_46 = r"\Temp\IPUSB656.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN656", "IPNCM656"
    NAME_46 = "CEProbe_A4L_656_postm4"
    OPEN_46, DONE_46, SIZE_46 = 0x98554950, 0x98444E45, 12244
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36353605)
    OWNER_46 = "CEProbe656Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP656"
elif NEXT655:
    DLL_46 = r"\Temp\IPUSB655.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN655", "IPNCM655"
    NAME_46 = "CEProbe_A4L_655_verify"
    OPEN_46, DONE_46, SIZE_46 = 0x97554950, 0x97444E45, 12148
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36353505)
    OWNER_46 = "CEProbe655Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP655"
elif NEXT654:
    DLL_46 = r"\Temp\IPUSB654.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN654", "IPNCM654"
    NAME_46 = "CEProbe_A4L_654_events"
    OPEN_46, DONE_46, SIZE_46 = 0x96554950, 0x96444E45, 12036
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36353405)
    OWNER_46 = "CEProbe654Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP654"
elif NEXT653:
    DLL_46 = r"\Temp\IPUSB653.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN653", "IPNCM653"
    NAME_46 = "CEProbe_A4L_653_delivery"
    OPEN_46, DONE_46, SIZE_46 = 0x95554950, 0x95444E45, 11892
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36353305)
    OWNER_46 = "CEProbe653Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP653"
elif NEXT652:
    DLL_46 = r"\Temp\IPUSB652.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN652", "IPNCM652"
    NAME_46 = "CEProbe_A4L_652_firstdata"
    OPEN_46, DONE_46, SIZE_46 = 0x94554950, 0x94444E45, 11772
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x36353205)
    OWNER_46 = "CEProbe652Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP652"
elif NEXT651:
    DLL_46 = r"\Temp\IPUSB651.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN651", "IPNCM651"
    NAME_46 = "CEProbe_A4L_651_m4mfi"
    OPEN_46, DONE_46, SIZE_46 = 0x93554950, 0x93444E45, 11640
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B2B)
    OWNER_46 = "CEProbe651Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP651"
elif NEXT650:
    DLL_46 = r"\Temp\IPUSB650.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN650", "IPNCM650"
    NAME_46 = "CEProbe_A4L_650_ndseed"
    OPEN_46, DONE_46, SIZE_46 = 0x92554950, 0x92444E45, 11616
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B2A)
    OWNER_46 = "CEProbe650Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP650"
elif NEXT649:
    DLL_46 = r"\Temp\IPUSB649.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN649", "IPNCM649"
    NAME_46 = "CEProbe_A4L_649_pairsetup"
    OPEN_46, DONE_46, SIZE_46 = 0x91554950, 0x91444E45, 11616
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B29)
    OWNER_46 = "CEProbe649Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP649"
elif NEXT648:
    DLL_46 = r"\Temp\IPUSB648.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN648", "IPNCM648"
    NAME_46 = "CEProbe_A4L_648_postacc"
    OPEN_46, DONE_46, SIZE_46 = 0x90554950, 0x90444E45, 11560
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B28)
    OWNER_46 = "CEProbe648Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP648"
elif NEXT647:
    DLL_46 = r"\Temp\IPUSB647.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN647", "IPNCM647"
    NAME_46 = "CEProbe_A4L_647_fe80v4"
    OPEN_46, DONE_46, SIZE_46 = 0x8F554950, 0x8F444E45, 11512
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B27)
    OWNER_46 = "CEProbe647Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP647"
elif NEXT646:
    DLL_46 = r"\Temp\IPUSB646.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN646", "IPNCM646"
    NAME_46 = "CEProbe_A4L_646_ncmctl"
    OPEN_46, DONE_46, SIZE_46 = 0x8E554950, 0x8E444E45, 11468
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B26)
    OWNER_46 = "CEProbe646Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP646"
elif NEXT645:
    DLL_46 = r"\Temp\IPUSB645.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN645", "IPNCM645"
    NAME_46 = "CEProbe_A4L_645_sched"
    OPEN_46, DONE_46, SIZE_46 = 0x8D554950, 0x8D444E45, 11416
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B25)
    OWNER_46 = "CEProbe645Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP645"
elif NEXT644:
    DLL_46 = r"\Temp\IPUSB644.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN644", "IPNCM644"
    NAME_46 = "CEProbe_A4L_644_cfg6"
    OPEN_46, DONE_46, SIZE_46 = 0x8C554950, 0x8C444E45, 11360
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B24)
    OWNER_46 = "CEProbe644Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP644"
elif NEXT643:
    DLL_46 = r"\Temp\IPUSB643.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN643", "IPNCM643"
    NAME_46 = "CEProbe_A4L_643_timing"
    OPEN_46, DONE_46, SIZE_46 = 0x8B554950, 0x8B444E45, 11360
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B23)
    OWNER_46 = "CEProbe643Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP643"
elif NEXT642:
    DLL_46 = r"\Temp\IPUSB642.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN642", "IPNCM642"
    NAME_46 = "CEProbe_A4L_642_timing"
    OPEN_46, DONE_46, SIZE_46 = 0x8A554950, 0x8A444E45, 11360
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B22)
    OWNER_46 = "CEProbe642Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP642"
elif NEXT641:
    DLL_46 = r"\Temp\IPUSB641.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN641", "IPNCM641"
    NAME_46 = "CEProbe_A4L_641_timing"
    OPEN_46, DONE_46, SIZE_46 = 0x89554950, 0x89444E45, 11360
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B21)
    OWNER_46 = "CEProbe641Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP641"
elif NEXT640:
    DLL_46 = r"\Temp\IPUSB640.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN640", "IPNCM640"
    NAME_46 = "CEProbe_A4L_640_timing"
    OPEN_46, DONE_46, SIZE_46 = 0x88554950, 0x88444E45, 11360
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B20)
    OWNER_46 = "CEProbe640Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP640"
elif NEXT637:
    DLL_46 = r"\Temp\IPUSB637.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN637", "IPNCM37"
    NAME_46 = "CEProbe_A4L_637_merge"
    OPEN_46, DONE_46, SIZE_46 = 0x87554950, 0x87444E45, 11084
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B19)
    OWNER_46 = "CEProbe637Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP637"
elif NEXT628:
    DLL_46 = r"\Temp\IPUSB628.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN628", "IPNCM28"
    NAME_46 = "CEProbe_A4L_628_net3"
    OPEN_46, DONE_46, SIZE_46 = 0x7C554950, 0x7C444E45, 10752
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B1C)
    OWNER_46 = "CEProbe628Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP628"
elif NEXT627:
    DLL_46 = r"\Temp\IPUSB627.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN627", "IPNCM27"
    NAME_46 = "CEProbe_A4L_627_ready"
    OPEN_46, DONE_46, SIZE_46 = 0x7B554950, 0x7B444E45, 10720
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B1B)
    OWNER_46 = "CEProbe627Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP627"
elif NEXT626:
    DLL_46 = r"\Temp\IPUSB626.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN626", "IPNCM26"
    NAME_46 = "CEProbe_A4L_626_reply"
    OPEN_46, DONE_46, SIZE_46 = 0x7A554950, 0x7A444E45, 10544
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B1A)
    OWNER_46 = "CEProbe626Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP626"
elif NEXT625:
    DLL_46 = r"\Temp\IPUSB625.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN625", "IPNCM25"
    NAME_46 = "CEProbe_A4L_625_reply"
    OPEN_46, DONE_46, SIZE_46 = 0x79554950, 0x79444E45, 10252
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B19)
    OWNER_46 = "CEProbe625Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP625"
elif NEXT624:
    DLL_46 = r"\Temp\IPUSB624.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN624", "IPNCM24"
    NAME_46 = "CEProbe_A4L_624_reply"
    OPEN_46, DONE_46, SIZE_46 = 0x78554950, 0x78444E45, 10188
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B18)
    OWNER_46 = "CEProbe624Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP624"
elif NEXT623:
    DLL_46 = r"\Temp\IPUSB623.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN623", "IPNCM23"
    NAME_46 = "CEProbe_A4L_623_reply"
    OPEN_46, DONE_46, SIZE_46 = 0x77554950, 0x77444E45, 10148
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B17)
    OWNER_46 = "CEProbe623Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP623"
elif NEXT622:
    DLL_46 = r"\Temp\IPUSB622.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN622", "IPNCM22"
    NAME_46 = "CEProbe_A4L_622_reply"
    OPEN_46, DONE_46, SIZE_46 = 0x76554950, 0x76444E45, 10116
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B16)
    OWNER_46 = "CEProbe622Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP622"
elif NEXT621:
    DLL_46 = r"\Temp\IPUSB621.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN621", "IPNCM21"
    NAME_46 = "CEProbe_A4L_621_reply"
    OPEN_46, DONE_46, SIZE_46 = 0x75554950, 0x75444E45, 10116
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B15)
    OWNER_46 = "CEProbe621Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP621"
elif NEXT620:
    DLL_46 = r"\Temp\IPUSB620.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN620", "IPNCM20"
    NAME_46 = "CEProbe_A4L_620_source"
    OPEN_46, DONE_46, SIZE_46 = 0x74554950, 0x74444E45, 10084
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B14)
    OWNER_46 = "CEProbe620Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP620"
elif NEXT619:
    DLL_46 = r"\Temp\IPUSB619.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN619", "IPNCM19"
    NAME_46 = "CEProbe_A4L_619_mac"
    OPEN_46, DONE_46, SIZE_46 = 0x73554950, 0x73444E45, 10084
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B13)
    OWNER_46 = "CEProbe619Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP619"
elif NEXT618:
    DLL_46 = r"\Temp\IPUSB618.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN618", "IPNCM18"
    NAME_46 = "CEProbe_A4L_618_uif"
    OPEN_46, DONE_46, SIZE_46 = 0x72554950, 0x72444E45, 10072
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B12)
    OWNER_46 = "CEProbe618Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP618"
elif NEXT617:
    DLL_46 = r"\Temp\IPUSB617.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN617", "IPNCM17"
    NAME_46 = "CEProbe_A4L_617_ab"
    OPEN_46, DONE_46, SIZE_46 = 0x71554950, 0x71444E45, 10072
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B11)
    OWNER_46 = "CEProbe617Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP617"
if V158:
    DLL_46 = r"\Temp\IPUSB58.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN58", "IPVONE"
    NAME_46 = "CEProbe_A4L_58_v1"
    OPEN_46, DONE_46, SIZE_46 = 0x58554950, 0x58444E45, 5496
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B58)
    OWNER_46 = "CEProbe58Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP58"
elif POWER:
    DLL_46 = r"\Temp\IPUSB57.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN57", "IPBATT"
    NAME_46 = "CEProbe_A4L_57_power"
    OPEN_46, DONE_46, SIZE_46 = 0x57554950, 0x57444E45, 5492
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B57)
    OWNER_46 = "CEProbe57Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP57"
elif CAPS:
    DLL_46 = r"\Temp\IPUSB56.DLL"
    HELPER_46, LAUNCHER_46 = "IPRUN56", "IPCAP"
    NAME_46 = "CEProbe_A4L_56_caps"
    OPEN_46, DONE_46, SIZE_46 = 0x56554950, 0x56444E45, 5488
    STAMP_46 = struct.pack("<4I", 0x41344C31, 0x9AD12651, 0x5CA171A0, 0x34313B56)
    OWNER_46 = "CEProbe56Owner"
    KEYS_46[-1] = TOP + r"\Default\Default\CEProbeIP56"
if MFI:
    PRE_OFF = 2156
    PRE_SIZE = 7292
if NEXT60:
    PRE_OFF = 2200
if NEXT61:
    PRE_OFF = 2208
if NEXT62:
    PRE_OFF = 2228
if NEXT63:
    PRE_OFF = 2304
if NEXT64:
    PRE_OFF = 2356
if NEXT65:
    PRE_OFF = 2388
if NEXT66:
    PRE_OFF = 2412
if NEXT67:
    PRE_OFF = 2444
if NEXT68:
    PRE_OFF = 2464
if NEXT69:
    PRE_OFF = 2468
if NEXT610:
    PRE_OFF = 2484
if NEXT612:
    PRE_OFF = 2488
if NEXT614:
    PRE_OFF = 2504
if NEXT616:
    PRE_OFF = 2516
SHIFT625 = 64 if NEXT625 else 0
if NEXT617:
    LW637_OFF = PRE_OFF + SHIFT625
    DIAG617_OFF = LW637_OFF
    PRE_OFF = DIAG617_OFF + (253 if NEXT637 else 170 if NEXT628 else 162 if NEXT627 else 118 if NEXT626 else 45 if NEXT624 else 35 if NEXT623 else 27 if NEXT621 else 19 if NEXT619 else 16) * 4
KIT_OFF = 9808 if NEXT616 else 9796 if NEXT614 else 9780 if NEXT612 else 9776 if NEXT610 else 9760 if NEXT69 else 9756 if NEXT68 else 9736 if NEXT67 else 9704 if NEXT66 else 9680 if NEXT65 else 9648 if NEXT64 else 9596 if NEXT63 else 9520 if NEXT62 else 9500 if NEXT61 else 9492 if NEXT60 else 9448 if MFI else 5276
SVC_OFF = 9828 if NEXT616 else 9816 if NEXT614 else 9800 if NEXT612 else 9796 if NEXT610 else 9780 if NEXT69 else 9776 if NEXT68 else 9756 if NEXT67 else 9724 if NEXT66 else 9700 if NEXT65 else 9668 if NEXT64 else 9616 if NEXT63 else 9540 if NEXT62 else 9520 if NEXT61 else 9512 if NEXT60 else 9468 if MFI else 5296
SYN_OFF = 9872 if NEXT616 else 9860 if NEXT614 else 9844 if NEXT612 else 9840 if NEXT610 else 9824 if NEXT69 else 9820 if NEXT68 else 9800 if NEXT67 else 9768 if NEXT66 else 9744 if NEXT65 else 9712 if NEXT64 else 9660 if NEXT63 else 9584 if NEXT62 else 9564 if NEXT61 else 9556 if NEXT60 else 9512 if MFI else 5340
CM_OFF = 9920 if NEXT616 else 9908 if NEXT614 else 9892 if NEXT612 else 9888 if NEXT610 else 9872 if NEXT69 else 9868 if NEXT68 else 9848 if NEXT67 else 9816 if NEXT66 else 9792 if NEXT65 else 9760 if NEXT64 else 9708 if NEXT63 else 9632 if NEXT62 else 9612 if NEXT61 else 9604 if NEXT60 else 9560 if MFI else 5388
ID_OFF = 9956 if NEXT616 else 9944 if NEXT614 else 9928 if NEXT612 else 9924 if NEXT610 else 9908 if NEXT69 else 9904 if NEXT68 else 9884 if NEXT67 else 9852 if NEXT66 else 9828 if NEXT65 else 9796 if NEXT64 else 9744 if NEXT63 else 9668 if NEXT62 else 9648 if NEXT61 else 9640 if NEXT60 else 9596 if MFI else 5424
if NEXT617:
    KIT_OFF, SVC_OFF, SYN_OFF, CM_OFF, ID_OFF = (
        off + PRE_OFF - DIAG617_OFF for off in (KIT_OFF, SVC_OFF, SYN_OFF, CM_OFF, ID_OFF)
    )
if NEXT637:
    DIAG617_OFF += 332
DRIVER_PATH = (SD668_STAGE or SD667_STAGE or SD666_STAGE or SD665_STAGE or SD664_STAGE or SD663_STAGE or SD662_STAGE or SD661_STAGE or SD660_STAGE or SD659_STAGE or SD658_STAGE or SD657_STAGE or SD656_STAGE or SD655_STAGE or SD654_STAGE or SD653_STAGE or SD652_STAGE or ROOT / ".build") / DLL_46.split("\\")[-1]
USB_DIR = "\\USB Disk\\CEProbe\\"
if SD_STAGE:
    import swap_model
    if SD668_STAGE:
        from build_sd668 import verify
    elif SD667_STAGE:
        from build_sd667 import verify
    elif SD666_STAGE:
        from build_sd666 import verify
    elif SD665_STAGE:
        from build_sd665 import verify
    elif SD664_STAGE:
        from build_sd664 import verify
    elif SD663_STAGE:
        from build_sd663 import verify
    elif SD662_STAGE:
        from build_sd662 import verify
    elif SD661_STAGE:
        from build_sd661 import verify
    elif SD660_STAGE:
        from build_sd660 import verify
    elif SD659_STAGE:
        from build_sd659 import verify
    elif SD658_STAGE:
        from build_sd658 import verify
    elif SD657_STAGE:
        from build_sd657 import verify
    elif SD656_STAGE:
        from build_sd656 import verify
    elif SD655_STAGE:
        from build_sd655 import verify
    elif SD654_STAGE:
        from build_sd654 import verify
    elif SD653_STAGE:
        from build_sd653 import verify
    elif SD652_STAGE:
        from build_sd652 import verify
    elif SD651_STAGE:
        from build_sd651 import verify
    elif SD650_STAGE:
        from build_sd650 import verify
    elif SD649_STAGE:
        from build_sd649 import verify
    elif SD648_STAGE:
        from build_sd648 import verify
    elif SD647_STAGE:
        from build_sd647 import verify
    elif SD646_STAGE:
        from build_sd646 import verify
    elif SD645_STAGE:
        from build_sd645 import verify
    elif SD644_STAGE:
        from build_sd644 import verify
    elif SD643_STAGE:
        from build_sd643 import verify
    elif SD642_STAGE:
        from build_sd642 import verify
    elif SD641_STAGE:
        from build_sd641 import verify
    elif SD640_STAGE:
        from build_sd640 import verify
    else:
        from build_sd639 import verify
    verify(SD_STAGE)
    USB_DIR = swap_model.USB = tl.USB = "\\Storage Card\\CEProbe\\"
    swap_model.ID = tl.ID = USB_DIR + "CP10.ID"
USB_ID = USB_DIR + "CP10.ID"
HELPER_IMAGE = (SD_STAGE/("IPSD668.EXE" if NEXT668 else "IPSD667.EXE" if NEXT667 else "IPSD666.EXE" if NEXT666 else "IPSD665.EXE" if NEXT665 else "IPSD664.EXE" if NEXT664 else "IPSD663.EXE" if NEXT663 else "IPSD662.EXE" if NEXT662 else "IPSD661.EXE" if NEXT661 else "IPSD660.EXE" if NEXT660 else "IPSD659.EXE" if NEXT659 else "IPSD658.EXE" if NEXT658 else "IPSD657.EXE" if NEXT657 else "IPSD656.EXE" if NEXT656 else "IPSD655.EXE" if NEXT655 else "IPSD654.EXE" if NEXT654 else "IPSD653.EXE" if NEXT653 else "IPSD652.EXE" if NEXT652 else "IPSD651.EXE" if NEXT651 else "IPSD650.EXE" if NEXT650 else "IPSD649.EXE" if NEXT649 else "IPSD648.EXE" if NEXT648 else "IPSD647.EXE" if NEXT647 else "IPSD646.EXE" if NEXT646 else "IPSD645.EXE" if NEXT645 else "IPSD644.EXE" if NEXT644 else "IPSD643.EXE" if NEXT643 else "IPSD642.EXE" if NEXT642 else "IPSD641.EXE" if NEXT641 else "IPSD640.EXE" if NEXT640 else "IPSD639.EXE")) if SD_STAGE else ROOT/".build"/(HELPER_46+".EXE")
LW_T640_OFF = 11084
TIMING640_NAMES = (
    "origin flags ready bootMs readyMs startAtMs startDoneMs pumpMs inMs rxMs "
    "outFullMs nsMs frNsMs naSeenMs naMatchMs synMs saMs acceptedMs dataMs closedMs "
    "preFirstMs preIdMs "
    + " ".join(f"preMs{i}" for i in range(16))
    + " poll pollMsg pollTimeout pollError pollStored pollMore "
    + " ".join(f"ctl{i}Ms" for i in range(4))
    + " " + " ".join(f"ctl{i}Kind" for i in range(4))
    + " " + " ".join(f"ctl{i}Len" for i in range(4))
    + " lastPump maxGap pumpCalls inSubmits ndState ndSeen ndChanges ndQueued "
    "dstAny dstTCP dst7000 dstUDP dstICMP6"
).split()

# Extra control rows for the 6.66 synthetic peer. None are real phone data.
TAIL666 = ((0x5001,11), (0x5001,33), (0x4158,18), (0x4155,11),
           (0xAE01,12), (0x5001,28), (0x5101,16))


def check_sends666(blob, expected):
    # Trace666 follows the unchanged 6.65 layout. Compare the ARM writer
    # against the trigger path, independently of the text formatter.
    offset = 12708
    np, ns, lost = struct.unpack_from("<3I", blob, offset)
    assert (np, ns, lost) == (timing640(blob)["poll"],len(expected),0)
    times = struct.unpack_from(f"<{ns}I", blob, offset+12+240*8)
    meta = struct.unpack_from(f"<{ns}H", blob, offset+12+240*8+243*4)
    assert [m>>5 & 7 for m in meta] == expected, (meta,times)
    assert not any(m&31 for m in meta) and list(times) == sorted(times)
    for at,m in zip(times,meta):
        why, prior = (m>>5)&7, m>>8
        if why in (2,3):
            assert at-times[0] >= (6000 if why==2 else 15000)
        if why == 4:
            assert 0 < prior <= np
            kind = struct.unpack_from("<I",blob,offset+12+240*4+4*(prior-1))[0]&65535
            assert kind == 0x4300


def timing640(out):
    vals = struct.unpack_from(f"<{len(TIMING640_NAMES)}I", out, LW_T640_OFF)
    return dict(zip(TIMING640_NAMES, vals))
LAUNCH_IMAGE = (SD_STAGE or ROOT/"release")/"CEProbe"/(LAUNCHER_46+".EXE")

# Synthetic DiPlay-style offline-mfi identity; never a real MFi credential.
if MFI:
    MFI_KEY = ec.generate_private_key(ec.SECP256R1())
    _now = datetime.now(timezone.utc)
    MFI_CERT = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CEProbe synthetic MFi test")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CEProbe synthetic MFi test")]))
        .public_key(MFI_KEY.public_key())
        .serial_number(55)
        .not_valid_before(_now - timedelta(days=1))
        .not_valid_after(_now + timedelta(days=365))
        .sign(MFI_KEY, hashes.SHA256())
    )
    MFI_CERT_DER = MFI_CERT.public_bytes(serialization.Encoding.DER)
    MFI_PK8 = MFI_KEY.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    MFI_P7B = pkcs7.serialize_certificates([MFI_CERT], serialization.Encoding.DER)
    MFI_CHALLENGE = bytes(range(32))

# Configure driver.iphone.test_live constants for CEProbe 4.6
tl.V13 = tl.V15 = tl.V17 = tl.V18 = tl.V19 = tl.V20 = tl.V21 = tl.V22 = tl.V23 = tl.V39 = True
tl.V14 = tl.V16 = tl.V24 = tl.V25 = tl.V26 = tl.V27 = tl.V28 = tl.V29 = False
tl.V30 = tl.V31 = tl.V32 = tl.V33 = tl.V34 = tl.V38 = tl.V40 = tl.V44 = False
if V158 or V1AUTH:
    # The larger 5.8/5.9/6.x launchers need a higher CE model mapping range.
    import swap_model
    gap = 0xd00000 if NEXT637 else 0xb00000 if NEXT629 else 0xac0000 if NEXT628 else 0xa80000 if NEXT627 else 0xa40000 if NEXT626 else 0xa00000 if NEXT625 else 0x9c0000 if NEXT624 else 0x980000 if NEXT623 else 0x940000 if NEXT622 else 0x900000 if NEXT617 else 0x880000 if NEXT616 else 0x800000 if NEXT615 or NEXT614 else 0x700000 if NEXT610 or NEXT69 else 0x600000 if NEXT65 else 0x500000 if NEXT61 else 0x420000
    swap_model.GATE = tl.GATE = gap
    tl.SNAP = tl.GATE + 4096
tl.VERSION = 668 if NEXT668 else 667 if NEXT667 else 666 if NEXT666 else 665 if NEXT665 else 664 if NEXT664 else 663 if NEXT663 else 662 if NEXT662 else 661 if NEXT661 else 660 if NEXT660 else 659 if NEXT659 else 658 if NEXT658 else 657 if NEXT657 else 656 if NEXT656 else 655 if NEXT655 else 654 if NEXT654 else 653 if NEXT653 else 652 if NEXT652 else 651 if NEXT651 else 650 if NEXT650 else 649 if NEXT649 else 648 if NEXT648 else 647 if NEXT647 else 646 if NEXT646 else 645 if NEXT645 else 644 if NEXT644 else 643 if NEXT643 else 642 if NEXT642 else 641 if NEXT641 else 640 if NEXT640 else 637 if NEXT637 else 629 if NEXT629 else 628 if NEXT628 else 627 if NEXT627 else 626 if NEXT626 else 625 if NEXT625 else 624 if NEXT624 else 623 if NEXT623 else 622 if NEXT622 else 621 if NEXT621 else 620 if NEXT620 else 619 if NEXT619 else 618 if NEXT618 else 617 if NEXT617 else 616 if NEXT616 else 615 if NEXT615 else 614 if NEXT614 else 613 if NEXT613 else 612 if NEXT612 else 611 if NEXT611 else 610 if NEXT610 else 69 if NEXT69 else 68 if NEXT68 else 67 if NEXT67 else 66 if NEXT66 else 65 if NEXT65 else 64 if NEXT64 else 63 if NEXT63 else 62 if NEXT62 else 61 if NEXT61 else 60 if NEXT60 else 59 if V1AUTH else 58 if V158 else 57 if POWER else 56 if CAPS else 55 if MFI else 54 if POST else 53 if INIT else 52 if DESC else 51 if IDENT else 50 if CSM else 49 if ISYN else 48 if KTLS else 47 if KIT else 46
tl.SIZE = SIZE_46
if SD652_STAGE or SD653_STAGE or SD654_STAGE or SD655_STAGE or SD656_STAGE or SD657_STAGE or SD658_STAGE or SD659_STAGE or SD660_STAGE or SD661_STAGE or SD662_STAGE or SD663_STAGE or SD664_STAGE or SD665_STAGE or SD666_STAGE or SD667_STAGE or SD668_STAGE:
    tl.DRIVER_IMAGE = DRIVER_PATH
tl.LAUNCH = LAUNCHER_46
tl.HELPER = HELPER_46
tl.REPORT = "QH" if NEXT637 else "QG" if NEXT629 else "QF" if NEXT628 else "QE" if NEXT627 else "QD" if NEXT626 else "QC" if NEXT625 else "QB" if NEXT624 else "QA" if NEXT623 else "PZ" if NEXT622 else "PY" if NEXT621 else "PX" if NEXT620 else "PV" if NEXT619 else "PU" if NEXT618 else "PT" if NEXT617 else "PS" if NEXT616 else "PQ" if NEXT615 else "PP" if NEXT614 else "PN" if NEXT613 else "PM" if NEXT612 else "PL" if NEXT611 else "PK" if NEXT610 else "PJ" if NEXT69 else "PI" if NEXT68 else "PH" if NEXT67 else "PG" if NEXT66 else "PF" if NEXT65 else "PE" if NEXT64 else "PD" if NEXT63 else "PC" if NEXT62 else "PB" if NEXT61 else "PA" if NEXT60 else "DA" if V1AUTH else "V1" if V158 else "PW" if POWER else "LC" if CAPS else "MF" if MFI else "PO" if POST else "IU" if INIT else "DP" if DESC else "DI" if IDENT else "CM" if CSM else "IS" if ISYN else "KS" if KTLS else "CK" if KIT else "PR"
tl.DLL = DLL_46
tl.KEYS = KEYS_46
tl.OWNER = OWNER_46
tl.STAMP = STAMP_46
tl.PATHDATA = (DLL_46 + "\0").encode("utf-16le")
tl.NAME = NAME_46
tl.OPEN = OPEN_46
tl.DONE = DONE_46

EXPECTED_DLL_IMPORTS = {
    "CloseHandle",
    "CreateFileMappingW",
    "GetLastError",
    "GetTickCount",
    "InterlockedCompareExchange",
    "LocalAlloc",
    "LocalFree",
    "MapViewOfFile",
    "Sleep",
    "UnmapViewOfFile",
}


def deterministic_rng(tag_byte):
    state = [tag_byte]

    def next_bytes(n):
        out = bytearray()
        for i in range(n):
            state[0] = (state[0] * 1103515245 + 12345) & 0x7FFFFFFF
            out.append(((state[0] >> 16) ^ i) & 0xFF)
        return bytes(out)

    return next_bytes


def check_pe():
    for path, is_dll in (
        (DRIVER_PATH, True),
        (HELPER_IMAGE, False),
        (LAUNCH_IMAGE, False),
    ):
        pe = pefile.PE(data=path.read_bytes())
        assert pe.FILE_HEADER.Machine == 0x1C0
        assert pe.OPTIONAL_HEADER.Subsystem == 9
        assert pe.is_dll() == is_dll
        assert 0 < pe.OPTIONAL_HEADER.SizeOfImage <= (0xb80000 if path.stem in ("IPNCM37","IPNCM640","IPNCM641","IPNCM642","IPNCM643","IPNCM644","IPNCM645","IPNCM646","IPNCM647","IPNCM648","IPNCM649","IPNCM650","IPNCM651","IPNCM652","IPNCM653","IPNCM654","IPNCM655","IPNCM656","IPNCM657","IPNCM658","IPNCM659","IPNCM660","IPNCM661","IPNCM662","IPNCM663","IPNCM664","IPNCM665","IPNCM666","IPNCM667","IPNCM668") else 0xaf0000 if path.stem=="IPNCM29" else 0xab0000 if path.stem=="IPNCM28" else 0xa70000 if path.stem=="IPNCM27" else 0xa30000 if path.stem=="IPNCM26" else 0x9f0000 if path.stem=="IPNCM25" else 0x9a0000 if path.stem=="IPNCM24" else 0x960000 if path.stem=="IPNCM23" else 0x940000 if path.stem=="IPNCM22" else 0x8e0000 if path.stem=="IPNCM21" else 0x8c0000 if path.stem=="IPNCM20" else 0x880000 if path.stem=="IPNCM19" else 0x840000 if path.stem in ("IPNCM17","IPNCM18") else 0x7c0000 if path.stem=="IPNCM16" else 0x760000 if path.stem=="IPNCM3" else 0x720000 if path.stem=="IPRTSP" else 0x6f0000 if path.stem=="IPTIMER" else 0x6d0000 if path.stem=="IPRESEND" else 0x690000 if path.stem=="IPNAFIX" else 0x650000 if path.stem=="IPPING" else 0x620000 if path.stem=="IPANNOUN" else 0x5e0000 if path.stem=="IPSERV" else 0x5a0000 if path.stem=="IPBONJ" else 0x560000 if path.stem=="IPMDNS" else 0x520000 if path.stem=="IPNET65" else 0x500000 if path.stem=="IPSTART" else 0x4d0000 if path.stem in ("IPAVAIL","IPTRACE") else 0x420000 if path.stem=="IPNEXT61" else 0x400000 if path.stem=="IPNEXT" else 0x3c0000 if path.stem=="IPDAUTH" else 0x350000 if path.stem=="IPVONE" else 0x308000 if path.stem=="IPBATT" else 0x2f0000 if path.stem=="IPCAP" else 0x310000 if path.stem=="IPMFI" else 0x2d0000 if path.stem=="IPPOST" else 0x2b0000 if path.stem=="IPINIT" else 0x280000 if path.stem=="IPDESC" else 0x250000 if path.stem=="IPIDEN" else 0x230000 if path.stem=="IPICSM" else 0x210000 if path.stem=="IPISYN" else 0x1D0000 if path.stem=="IPKTLS" else 0x1B0000 if KIT and path.stem=="IPKIT" else 0x180000)
        assert len(pe.DIRECTORY_ENTRY_IMPORT) == 1
        lib = pe.DIRECTORY_ENTRY_IMPORT[0]
        assert lib.dll.lower() == b"coredll.dll"
        if is_dll:
            assert {s.name.decode() for s in lib.imports} == EXPECTED_DLL_IMPORTS
            assert [s.name.decode() for s in pe.DIRECTORY_ENTRY_EXPORT.symbols] == [
                "USBDeviceAttach"
            ]


def unpack_pre(pre_bytes):
    (
        ready,
        root_bits,
        _rms,
        _hms,
        _cms,
        prov_err,
        root_der_len,
        host_der_len,
        plen,
        qlen,
        dplen,
        dqlen,
        iqlen,
        nlen,
        elen,
    ) = struct.unpack_from("<15I", pre_bytes, 0)
    assert ready == 1 and root_bits == 2048 and prov_err == 0
    assert 100 <= root_der_len <= 1024 and 100 <= host_der_len <= 1024
    priv = pre_bytes[60 : 60 + plen + qlen + dplen + dqlen + iqlen]
    off = 0
    p = int.from_bytes(priv[off : off + plen], "big")
    off += plen
    q = int.from_bytes(priv[off : off + qlen], "big")
    off += qlen
    dp = int.from_bytes(priv[off : off + dplen], "big")
    off += dplen
    dq = int.from_bytes(priv[off : off + dqlen], "big")
    off += dqlen
    iq = int.from_bytes(priv[off : off + iqlen], "big")
    pub = pre_bytes[60 + 640 : 60 + 640 + nlen + elen]
    n = int.from_bytes(pub[:nlen], "big")
    e = int.from_bytes(pub[nlen:], "big")
    root_priv = rsa.RSAPrivateNumbers(
        p=p, q=q, d=pow(e, -1, (p - 1) * (q - 1)), dmp1=dp, dmq1=dq, iqmp=iq,
        public_numbers=rsa.RSAPublicNumbers(e=e, n=n),
    ).private_key()
    root_der = pre_bytes[60 + 640 + 260 : 60 + 640 + 260 + root_der_len]
    host_der = pre_bytes[60 + 640 + 260 + 1024 : 60 + 640 + 260 + 1024 + host_der_len]
    host_id = pre_bytes[60 + 640 + 260 + 2048 : 60 + 640 + 260 + 2048 + 40].split(b"\0", 1)[0].decode()
    buid = pre_bytes[60 + 640 + 260 + 2048 + 40 : 60 + 640 + 260 + 2048 + 80].split(b"\0", 1)[0].decode()
    seed = pre_bytes[60 + 640 + 260 + 2048 + 80 : 60 + 640 + 260 + 2048 + 144]
    assert seed[:32] != seed[32:]
    return dict(root_der=root_der, host_der=host_der, host_id=host_id, buid=buid, root_priv=root_priv)


def verify_arm_pre_certs(pre_bytes):
    info = unpack_pre(pre_bytes)
    for uid in (info["host_id"], info["buid"]):
        parsed = uuid.UUID(uid)
        assert str(parsed).upper() == uid and parsed.version == 4
    assert info["host_id"] != info["buid"]

    rc = x509.load_der_x509_certificate(info["root_der"])
    hc = x509.load_der_x509_certificate(info["host_der"])
    assert rc.version == x509.Version.v3 and rc.serial_number == 1
    assert hc.version == x509.Version.v3 and hc.serial_number == 2
    assert len(rc.subject) == 0 and len(rc.issuer) == 0
    assert len(hc.subject) == 0 and len(hc.issuer) == 0
    assert rc.public_key().key_size == 2048 and hc.public_key().key_size == 2048

    bc_r = rc.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    assert bc_r.critical and bc_r.value.ca is True
    assert not any(e.oid == ExtensionOID.KEY_USAGE for e in rc.extensions)

    bc_h = hc.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    ku_h = hc.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
    assert bc_h.critical and bc_h.value.ca is False
    assert ku_h.critical and ku_h.value.digital_signature and ku_h.value.key_encipherment

    rc.public_key().verify(rc.signature, rc.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())
    rc.public_key().verify(hc.signature, hc.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())

    store = crypto.X509Store()
    store.add_cert(crypto.X509.from_cryptography(rc))
    crypto.X509StoreContext(store, crypto.X509.from_cryptography(rc)).verify_certificate()
    return info


class LockdownServer:
    """Real pyOpenSSL TLS 1.2 mock lockdownd server over USBMUX 2.0 TCP frames."""

    def __init__(self, case, wrong_cert_pair=None):
        self.case = case
        self.wrong_cert_pair = wrong_cert_pair
        self.dev_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.setup_seen = False
        self.sport = 0
        self.srv_seq = 0x22334455
        self.cli_seq = 0
        self.mux = 10
        self.last_cli_mux = 0
        self.tcp_open = False
        self.rx_buf = bytearray()
        self.out_frames = []
        self.paired_record = None
        self.pair_attempts = 0
        self.buid_set = False
        self.ssl = None
        self.tls_handshook = False
        self.server_closed = False
        self.query_seen = False
        self.stop_seen = False
        self.kit_seen = False
        self.remote = 62078
        self.service = None
        self.svc_request_count = 0
        self.host_mux = 0
        self.first_random = None
        self.syn_writes = 0
        self.id_writes = 0
        self.mfi_stage = 0
        self.post_writes = 0
        self.start_writes = 0
        self.last_mfi_seq = 0
        self.on_stop_callback = None
        self.on_start_sent = None

    def _dev_pub_pem_data(self):
        if self.case == "bad_devpub":
            return b"-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----\n"
        if self.case == "spki_pub":
            return self.dev_key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        return self.dev_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.PKCS1
        )

    def _emit_tcp(self, flags, payload=b"", sport=None):
        dest_port = self.sport if sport is None else sport
        pkt = (
            header(6, 36 + len(payload), self.mux, self.last_cli_mux, 0xFACEFACE)
            + tcp(self.remote, dest_port, self.srv_seq, self.cli_seq, flags)
            + payload
        )
        self.mux += 1
        self.srv_seq = (self.srv_seq + len(payload) + (1 if (flags & 3) else 0)) & 0xFFFFFFFF
        chunk = 19 if self.case == "tiny_frames" else 512
        for off in range(0, len(pkt), chunk):
            self.out_frames.append(pkt[off : off + chunk])

    def _emit_plist(self, obj, encrypted=False):
        raw = plistlib.dumps(obj, fmt=plistlib.FMT_XML)
        framed = struct.pack(">I", len(raw)) + raw
        if encrypted:
            self.ssl.send(framed)
            self._drain_ssl()
        else:
            self._emit_tcp(0x18, framed)

    def _build_ssl(self, record):
        root_x = x509.load_pem_x509_certificate(record["RootCertificate"])
        dev_x = x509.load_pem_x509_certificate(record["DeviceCertificate"])
        root_x.public_key().verify(
            dev_x.signature, dev_x.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256()
        )
        assert dev_x.public_key().public_numbers() == self.dev_key.public_key().public_numbers()

        ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
        ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
        ctx.set_max_proto_version(SSL.TLS1_2_VERSION)
        cipher = {
            "suite_ecdhe_sha384": "ECDHE-RSA-AES256-GCM-SHA384",
            "suite_rsa_fallback": "AES128-GCM-SHA256",
        }.get(self.case, "ECDHE-RSA-AES128-GCM-SHA256")
        ctx.set_cipher_list(cipher.encode("ascii"))

        if self.case == "bad_server_cert":
            bad_c = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([]))
                .issuer_name(x509.Name([]))
                .public_key(self.rogue_key.public_key())
                .serial_number(99)
                .not_valid_before(dev_x.not_valid_before_utc)
                .not_valid_after(dev_x.not_valid_after_utc)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .sign(self.rogue_key, hashes.SHA256())
            )
            ctx.use_certificate(bad_c)
            ctx.use_privatekey(self.rogue_key)
        elif self.case == "wrong_server_key":
            wrong_cert, wrong_key = self.wrong_cert_pair
            ctx.use_certificate(wrong_cert)
            ctx.use_privatekey(wrong_key)
        else:
            ctx.use_certificate(dev_x)
            ctx.use_privatekey(self.dev_key)
        ctx.check_privatekey()
        ctx.get_cert_store().add_cert(crypto.X509.from_cryptography(root_x))
        ctx.set_verify(
            SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT,
            lambda conn, cert, err, depth, ok: bool(ok),
        )
        self.ssl = SSL.Connection(ctx, None)
        self.ssl.set_accept_state()

    def _drain_ssl(self):
        buf = bytearray()
        while True:
            try:
                part = self.ssl.bio_read(16384)
            except SSL.WantReadError:
                break
            buf.extend(part)
        if buf:
            if self.case == "tiny_frames":
                half = len(buf) // 2
                if half:
                    self._emit_tcp(0x18, bytes(buf[:half]))
                    self._emit_tcp(0x18, bytes(buf[half:]))
                else:
                    self._emit_tcp(0x18, bytes(buf))
            else:
                for off in range(0, len(buf), 1200):
                    self._emit_tcp(0x18, bytes(buf[off : off + 1200]))

    def _handle_plist(self, msg):
        req = msg["Request"]
        if req == "SetValue":
            assert msg["Label"] == "CEProbe" and msg["Key"] == "UntrustedHostBUID"
            self.buid_set = True
            self._emit_plist({"Request": "SetValue", "Key": "UntrustedHostBUID"})
            return
        if req == "GetValue":
            assert msg["Label"] == "CEProbe" and msg["Key"] == "DevicePublicKey"
            self._emit_plist(
                {"Request": "GetValue", "Key": "DevicePublicKey", "Value": self._dev_pub_pem_data()}
            )
            return
        if req == "Pair":
            assert self.buid_set and msg["ProtocolVersion"] == "2"
            assert msg["PairingOptions"] == {"ExtendedPairingErrors": True}
            pr = msg["PairRecord"]
            assert set(pr) == {
                "DeviceCertificate",
                "HostCertificate",
                "HostID",
                "RootCertificate",
                "SystemBUID",
            }
            self.paired_record = pr
            self.pair_attempts += 1
            if self.case in ("pending_then_ok", "pending_cert"):
                if self.pair_attempts == 2:
                    self._emit_tcp(0x10, sport=max(1, self.sport - 1))
                if self.pair_attempts < 3:
                    self._emit_plist({"Request": "Pair", "Error": "PairingDialogResponsePending"})
                    return
            elif self.case == "locked_then_ok":
                if self.pair_attempts == 1:
                    self._emit_plist({"Request": "Pair", "Error": "PasswordProtected"})
                    return
                if self.pair_attempts == 2:
                    self._emit_plist({"Request": "Pair", "Error": "PairingDialogResponsePending"})
                    return
            elif self.case == "denied":
                self._emit_plist({"Request": "Pair", "Error": "UserDeniedPairing"})
                return
            elif self.case == "locked_timeout":
                self._emit_plist({"Request": "Pair", "Error": "PasswordProtected"})
                return
            elif self.case == "pending_timeout":
                self._emit_plist({"Request": "Pair", "Error": "PairingDialogResponsePending"})
                return
            elif self.case == "remote_error":
                self._emit_plist({"Request": "Pair", "Error": "InvalidPairRecord"})
                return
            elif self.case == "stop_during_pending":
                if self.pair_attempts == 2 and self.on_stop_callback:
                    self.on_stop_callback()
                self._emit_plist({"Request": "Pair", "Error": "PairingDialogResponsePending"})
                return
            elif self.case == "bplist_err":
                self._emit_tcp(0x18, struct.pack(">I", 8) + b"bplist00")
                return
            self._emit_plist({"Request": "Pair", "EscrowBag": b"SECRET_ESCROW_BAG_12345"})
            return
        if req == "StartSession":
            assert (
                self.paired_record is not None
                and self.paired_record["HostID"] == msg["HostID"]
                and self.paired_record["SystemBUID"] == msg["SystemBUID"]
            )
            if self.case == "start_session_error":
                self._emit_plist({"Request": "StartSession", "Error": "InvalidHostID"})
                return
            if self.case == "no_ssl":
                self._emit_plist(
                    {"Request": "StartSession", "EnableSessionSSL": False, "SessionID": "SESS-46-TEST-ID"}
                )
                return
            self._build_ssl(self.paired_record)
            self._emit_plist(
                {"Request": "StartSession", "EnableSessionSSL": True, "SessionID": "SESS-46-TEST-ID"}
            )
            return

    def _handle_tls_plist(self, msg):
        req = msg["Request"]
        if req == "QueryType":
            self.query_seen = True
            if self.case == "tls_query_error":
                self._emit_plist({"Request": "QueryType", "Error": "Denied"}, encrypted=True)
            else:
                self._emit_plist({"Request": "QueryType", "Type": "com.apple.mobile.lockdown"}, encrypted=True)
            return
        if req == "StartService":
            assert KIT and self.tls_handshook and self.query_seen and not self.kit_seen
            assert msg == {"Request":"StartService","Label":"CEProbe","Service":"com.apple.carkit.service"}
            self.kit_seen = True
            variants = {
                "kit_invalid":{"Error":"InvalidService"}, "kit_limit":{"Error":"ServiceLimit"},
                "kit_denied":{"Error":"ServiceProhibited"}, "kit_error":{"Error":"Other"},
                "kit_missing":{}, "kit_zero":{"Port":0}, "kit_high":{"Port":65536},
                "kit_type":{"Port":"1234"}, "kit_echo":{"Service":"other","Port":1010},
                "kit_plain":{"Port":7777,"EnableServiceSSL":False}, "kit_noflag":{"Port":1},
                "kit_conflict":{"Port":1,"Error":"InvalidService"},
                "svc_reserved":{"Port":62078,"EnableServiceSSL":True}
            }
            fields=variants.get(self.case,{"Port":32123,"Service":msg["Service"],"EnableServiceSSL":True})
            self._emit_plist({"Request":"StartService",**fields},encrypted=True)
            return
        if req == "StopSession":
            assert self.kit_seen == KIT
            assert not self.service or not self.service.tcp_open
            assert msg["SessionID"] == "SESS-46-TEST-ID"
            self.stop_seen = True
            if self.case == "stop_session_error":
                self._emit_plist({"Request": "StopSession", "Error": "InvalidSession"}, encrypted=True)
            else:
                self._emit_plist({"Request": "StopSession"}, encrypted=True)
            return
        raise AssertionError(req)

    def _mfi_send(self, message, seq, ack):
        def add_sum(data):
            return data + bytes([-sum(data) & 255])
        self.last_mfi_seq = seq & 0xff
        head = struct.pack(">HH4B", 0xFF5A, 10 + len(message), 0x40, seq, ack, 10)
        frame = add_sum(head) + add_sum(message)
        self.ssl.send(frame)
        self._drain_ssl()

    def on_mfi55(self, pt):
        assert pt[0:2] == b"\xff\x5a" and sum(pt) & 255 == 0
        size = struct.unpack_from(">H", pt, 2)[0]
        assert size == len(pt) and pt[4] == 0x40 and pt[7] == 10
        client_seq = pt[5]
        payload = pt[9:-1]
        assert len(payload) >= 6 and payload[:2] == b"\x40\x40"
        length, kind = struct.unpack_from(">HH", payload, 2)
        assert length == len(payload)

        def param0(message):
            assert len(message) >= 10
            n, tag = struct.unpack_from(">HH", message, 6)
            assert tag == 0 and n + 6 == len(message)
            return message[10:]

        case = self.case
        seq_base = 1 if V1AUTH else 2
        if NEXT62 and self.mfi_stage == 5:
            if NEXT64 and kind == 0x4301:
                if NEXT617:
                    expected_mac = ncm617_mac(case).hex(":").encode("ascii")
                    assert expected_mac + b"\0" in payload and b"950.7.1\0" in payload
                    if NEXT647:
                        assert b"fe80::2\0" in payload
                    if not self.start_writes:
                        self.initial_start = payload
                    assert payload == self.initial_start
                self.start_writes += 1
                if NEXT64X and self.on_start_sent is not None:
                    self.on_start_sent()
                if NEXT640 and getattr(self, "post_after_start", False) and self.start_writes == 1:
                    # Delayed metadata only: a non-availability message after start.
                    msg = struct.pack(">3H", 0x4040, 11, 0x5001) + b"\0" * 5
                    if NEXT666 and self.post_after_start in ("tail666", "avail666"):
                        msg = b"".join(
                            self.avail666 if i == 4 and self.post_after_start == "avail666"
                            else struct.pack(">3H", 0x4040, ml, mk) + bytes(ml-6)
                            for i,(mk,ml) in enumerate(TAIL666))
                    self._mfi_send(msg, (self.last_mfi_seq + 1) & 0xff, client_seq)
                if NEXT627 and case == "mux627" and self.start_writes == 1:
                    # One non-0x4300 CSM message arrives during the NCM window.
                    self._mfi_send(struct.pack(">3H", 0x4040, 11, 0x4155) + b"\0" * 5,
                                   (self.last_mfi_seq + 1) & 0xff, client_seq)
                return
            assert kind in (0xAE03, 0x5000, 0x5200, 0xAE00, 0x4157, 0x4154), (case, kind)
            self.post_writes += 1
            return
        if self.mfi_stage == 0:
            assert kind == 0xAA01
            assert param0(payload) == MFI_CERT_DER
            if case == "auth_reject":
                self._mfi_send(struct.pack(">3H", 0x4040, 6, 0xAA04), seq_base, client_seq)
                self.mfi_stage = 2
                return
            if case == "auth_cert_only":
                self.mfi_stage = 1
                return
            challenge = MFI_CHALLENGE[:20] if case == "auth_bad_challenge" else MFI_CHALLENGE
            csm = struct.pack(">5H", 0x4040, 10 + len(challenge), 0xAA02, 4 + len(challenge), 0) + challenge
            self._mfi_send(csm, seq_base, client_seq)
            self.mfi_stage = 1
            return
        if self.mfi_stage == 1:
            assert kind == 0xAA03
            signature = param0(payload)
            assert len(signature) == 64
            der = encode_dss_signature(int.from_bytes(signature[:32], "big"),
                                       int.from_bytes(signature[32:], "big"))
            MFI_KEY.public_key().verify(der, MFI_CHALLENGE, ec.ECDSA(Prehashed(hashes.SHA256())))
            self._mfi_send(struct.pack(">3H", 0x4040, 6, 0xAA05), seq_base + 1, client_seq)
            if NEXT60:
                if case in ("post_proactive","post_reject"):
                    self.mfi_stage = 2
                elif case == "post_other":
                    self._mfi_send(struct.pack(">3H", 0x4040, 6, 0x4300), seq_base + 2, client_seq)
                    self.mfi_stage = 5
                else:
                    self._mfi_send(struct.pack(">3H", 0x4040, 6, 0x1D00), seq_base + 2, client_seq)
                    self.mfi_stage = 3
            else:
                self.mfi_stage = 2
            return
        if NEXT60 and self.mfi_stage in (2, 3):
            assert kind == 0x1D01
            assert b"CEProbe" in payload and (b"6.1" if NEXT61 else b"6.0") in payload
            if NEXT617:
                # Check the actual transmitted field, not just the report.
                assert not (NEXT618 and case == "ncm617_no_mode")
                usb = b"USBHostTransport\0" + struct.pack(">HHHHBHH", 4, 2, 5, 3, NCM_UIF, 4, 4)
                assert payload.count(b"USBHostTransport\0") == 1
                if NEXT643 or NEXT644:
                    def tlv643(tag, value):
                        return struct.pack(">HH", 4 + len(value), tag) + value
                    route_inner = (tlv643(0, struct.pack(">H", 42)) +
                                   tlv643(1, b"RouteGuidance\0") +
                                   tlv643(2, struct.pack(">H", 64)) +
                                   tlv643(4, struct.pack(">H", 64)) +
                                   tlv643(6, struct.pack(">H", 8)) +
                                   tlv643(7, struct.pack(">H", 64)) +
                                   tlv643(8, struct.pack(">H", 8)))
                    assert payload.endswith(tlv643(30, route_inner)), payload[-96:]
                else:
                    assert payload.endswith(usb)
            if case == "post_reject":
                reject = struct.pack(">3H", 0x4040, 10, 0x1D03) + struct.pack(">HH", 4, 6) if NEXT61 else struct.pack(">3H", 0x4040, 6, 0x1D03)
                self._mfi_send(reject, 3, client_seq)
                self.mfi_stage = 5
                return
            accepted_seq = 4 if self.mfi_stage == 3 else 3
            self._mfi_send(struct.pack(">3H", 0x4040, 6, 0x1D02), accepted_seq, client_seq)
            if NEXT62:
                ident = b"USBHostTransport\0"
                nested = struct.pack(">HHB", 5, 0, 1) + struct.pack(">HH", 4 + len(ident), 1) + ident
                group = struct.pack(">HH", 4 + len(nested), 0) + nested
                avail = struct.pack(">3H", 0x4040, 6 + len(group), 0x4300) + group
                if NEXT666:
                    self.avail666 = avail
                if NEXT63 and case in ("post_push", "post_push16"):
                    if NEXT625:
                        if case == "post_push":
                            # Replay the QB01 order: 0x4300 is the 9th message.
                            pushes = ((0x5001, 55), (0xAE01, 12), (0xAE01, 11), (0xAE01, 11),
                                      (0x5001, 28), (0x5001, 33), (0x4158, 33), (0x4155, 11))
                        else:
                            # Fill the widened window: 0x4300 is the 16th message.
                            pushes = ((0x5001, 55),) * 15
                        for i, (mk, ml) in enumerate(pushes):
                            body = struct.pack(">HH", ml - 6, 0) + b"\0" * (ml - 10)
                            self._mfi_send(struct.pack(">3H", 0x4040, ml, mk) + body,
                                           accepted_seq + 1 + i, client_seq)
                        self._mfi_send(avail, accepted_seq + 1 + len(pushes), client_seq)
                    else:
                        param = struct.pack(">HH", 49, 0) + b"\0" * 45
                        push = struct.pack(">3H", 0x4040, 55, 0x5001) + param
                        self._mfi_send(push, accepted_seq + 1, client_seq)
                        self._mfi_send(avail, accepted_seq + 2, client_seq)
                else:
                    self._mfi_send(avail, accepted_seq + 1, client_seq)
            else:
                self._mfi_send(struct.pack(">3H", 0x4040, 6, 0x4300), accepted_seq + 1, client_seq)
            self.mfi_stage = 5
            return
        raise AssertionError((case, self.mfi_stage, kind))

    def on_link49(self, pt):
        # Independent wire encoder. No further session payload is allowed.
        def add_sum(data):
            return data + bytes([-sum(data) & 255])
        def frame(flags, seq, ack, body=b"", override=None, session=0):
            length = override or (9 + len(body) + bool(body))
            head=struct.pack(">HH4B",0xff5a,length,flags,seq,ack,session)
            return add_sum(head) + (add_sum(body) if body else b"")
        marker=bytes.fromhex("ff550200ee10")
        if V1AUTH and self.syn_writes>=2 and len(pt)>9:
            return self.on_mfi55(pt)
        if V158 and self.syn_writes:
            # Only link ACKs may follow the offer, even if identification is requested.
            assert pt == frame(64,99,255), "v1 must never send CSM data"
        if IDENT and not V158 and self.syn_writes>=2 and len(pt)>9:
            if CAPS and self.id_writes:
                assert self.id_writes == 1 and not getattr(self, "cancel_seen", False)
                # Only the empty CancelIdentification message is allowed, once.
                assert self.case in ("id_reject", "id_power_reject", "id_empty6",
                                     "id_lists", "id_split6", "id_unknown6", "id_legacy")
                ack = 2 if self.case == "id_split6" else 1
                assert pt == frame(64, 101, ack, struct.pack(">3H", 0x4040, 6, 0x1d05), session=10)
                self.cancel_seen = True
                return
            if MFI and self.id_writes>=1:
                return self.on_mfi55(pt)
            self.id_writes+=1
            assert self.id_writes==1
            case=self.case
            def param(k,v):
                return struct.pack(">HH",len(v)+4,k)+v
            def text(k,s):
                return param(k,s.encode()+b"\0")
            fields=b"".join(text(k,x) for k,x in enumerate(
                ["CEProbe","WinCE-USB","CEProbe Project","DEVELOPMENT","5.7" if POWER else "5.6" if CAPS else "5.5" if MFI else "5.4" if POST else "5.3" if INIT else "5.2" if DESC else "5.1","ARM"]))
            sent_caps=struct.pack(">2H",0xaa01,0xaa03) if MFI else b""
            received = struct.pack(">5H",0x4300,0xaa00,0xaa02,0xaa04,0xaa05)
            if POWER:
                sent_caps = struct.pack(">2H", 0xae00, 0xae02)
                received = struct.pack(">H", 0xae01) + received
            elif CAPS:
                sent_caps = struct.pack(">2H", 0x1d01, 0x1d05)
                received = struct.pack(">3H", 0x1d00, 0x1d02, 0x1d03) + received
            fields += param(6, sent_caps) + param(7, received)
            if DESC:
                fields+=param(8,struct.pack(">B",0))+param(9,struct.pack(">H",0))
            fields+=text(12,"zh")+text(13,"zh")
            fields+=param(16,param(0,b"\0\0")+text(1,"USBHostTransport")+param(2,b""))
            def message(kind,body=b""):
                return struct.pack(">3H",0x4040,6+len(body),kind)+body
            prior=2 if case=="cm_split" else 0
            expected_ident = frame(64,100,prior,message(0x1d01,fields),session=10)
            assert pt==expected_ident and len(pt)==(178 if POWER else 182 if CAPS else 176 if MFI else 172 if DESC else 161), (
                len(pt), len(expected_ident), pt[:24].hex(), expected_ident[:24].hex())
            def reply(body,offset=1,ack=100,session=10):
                return frame(64,prior+offset,ack,body,session=session)
            accepted=message(0x1d02)
            auth=message(0xaa00)
            notice=message(0x4300)
            if case=="id_timeout": return
            responses={
                "id_accepted":reply(accepted),
                "id_power_reject":reply(message(0x1d03,param(8,b"")+param(9,b""))),
                "id_reject":reply(message(0x1d03,param(7,struct.pack(">2H",0x4300,0xaa00))+param(8,b"")+param(61,b""))),
                "id_auth":reply(auth), "id_notice":reply(notice), "id_other":reply(message(0x3100)),
                "id_again":reply(message(0x1d00)), "id_ack":frame(64,0,100)+reply(accepted+auth),
                "id_follow_notice":reply(accepted)+reply(notice,2),
                "id_follow_status":reply(accepted+message(0xaa04)),
                "id_follow_other":reply(accepted+message(0x3100)),
                "id_follow_bad":reply(accepted+b"broken"),
                "id_split":reply(accepted[:2])+reply(accepted[2:]+auth,2),
                "id_ack_wrong":reply(accepted,ack=99), "id_seq":reply(accepted,offset=2),
                "id_session":reply(accepted,session=12), "id_reset":frame(16,0,100),
                "id_bad_length":reply(message(0x1d02,b"x")),
                "id_bad_tlv":reply(message(0x1d03,b"\0\0\0\0")),
                "id_bad_magic":reply(b"xx"+accepted[2:]),
                "id_large":reply(bytes.fromhex("4040ffff1d02")),
            }
            if CAPS:
                empty6 = message(0x1d03, param(6, b""))
                both = param(6,sent_caps) + param(7,received[:2 if POWER else 6])
                responses.update({
                    "id_empty6": reply(empty6),
                    "id_split6": reply(empty6[:7]) + reply(empty6[7:], 2),
                    "id_lists": reply(message(0x1d03, both)),
                    "id_unknown6": reply(message(0x1d03, param(6, b"xx"))),
                    "id_tail6": reply(empty6 + accepted),
                    "id_extra6": reply(empty6) + reply(auth, 2),
                    "id_odd6": reply(message(0x1d03, param(6, b"x"))),
                    "id_odd7": reply(message(0x1d03, param(7, b"x"))),
                })
            if POWER:
                level = param(6,struct.pack(">H",100))
                good = message(0xae01,level)
                high = message(0xae01,param(6,struct.pack(">H",101)))
                # Replay the 5.6 rejected names, distinct from the current list.
                legacy = param(6,struct.pack(">2H",0x1d01,0x1d05))+param(7,struct.pack(">3H",0x1d00,0x1d02,0x1d03))
                responses.update({
                    "id_legacy":reply(message(0x1d03,legacy)),
                    "id_battery":reply(good),
                    "id_battery_high":reply(high),
                    "id_battery_dup":reply(message(0xae01,level+level)),
                    "id_battery_trunc":reply(message(0xae01,level[:-1])),
                    "id_battery_size":reply(message(0xae01,param(6,b"\x01"))),
                    "id_battery_tail":reply(message(0xae01,level+b"\x00")),
                    "id_battery_empty":reply(message(0xae01)),
                    "id_battery_after":reply(accepted+good),
                    "id_battery_after_bad":reply(accepted+high),
                    "id_battery_split":reply(accepted+good[:7])+reply(good[7:],2),
                    "id_battery_zero":reply(accepted+message(0xae01,param(5,b"\0")+param(6,b"\0\0"))),
                })
            out=responses.get(case,reply(accepted+auth))
            if MFI and case=="auth_timeout":
                out=reply(accepted)
            if case=="id_checksum": out=out[:-1]+bytes([out[-1]^1])
            chunks=[out] if case!="id_split" else [out[:2],out[2:7],out[7:14],out[14:]]
            for chunk in chunks:
                self.ssl.send(chunk)
                self._drain_ssl()
            return
        self.syn_writes += 1
        if self.syn_writes>=2:
            assert pt == frame(64,99,255), "only link ACK permitted"
            case=self.case
            if V1AUTH:
                if case in ("auth_timeout",):
                    return
                out=frame(64,0,99,struct.pack(">3H",0x4040,6,0xaa00),session=10)
                self.ssl.send(out)
                self._drain_ssl()
                return
            if self.syn_writes>2:
                assert CSM and self.syn_writes==3 and case in ("cm_repeat","cm_twice")
            if not CSM or case in ("syn_no_desc","cm_merged","cm_timeout","cm_id"): return
            if case==("cm_v2" if V158 else "cm_v1"): return
            def data(body,seq=0,session=10):
                return frame(64,seq,99,body,session=session)
            kind={"cm_auth":0xaa00,"cm_status":0xaa04,"cm_ident":0x1d02,"cm_other":0x3100,
                  "cm_cert_split":0xaa00,"pending_cert":0xaa00,"cm_challenge":0xaa02,
                  "cm_challenge_split":0xaa02,"cm_cert_short":0xaa00,
                  "cm_challenge_badcheck":0xaa02}.get(case,0x1d00)
            extra=b"SECRET_PAYLOAD" if case=="cm_auth" else b""
            if case in ("cm_cert_split","cm_challenge","cm_challenge_split","cm_cert_short","cm_challenge_badcheck"):
                extra=b"SECRET_PAYLOAD"
            if case=="id_param": extra=b"1234"
            c=struct.pack(">HHH",0x4040,6+len(extra),kind)+extra
            reply=data(c)
            split = case in ("cm_split","cm_cert_split","cm_challenge_split")
            if split: reply=data(c[:1])+data(c[1:4],1)+data(c[4:],2)
            if case=="cm_cert_short": reply=data(c[:-1])
            if case=="cm_tail": reply+=data(c,1)
            if case=="cm_concat": reply=data(c+c)
            if case=="cm_ack": reply=frame(64,255,99)+reply
            if case=="cm_partial": reply=data(c[:5])
            if case=="cm_badhead": reply=reply[:8]+bytes([reply[8]^1])+reply[9:]
            if case=="cm_badlen": reply=frame(64,0,99,override=1025,session=10)
            if case in ("cm_badcheck","cm_challenge_badcheck"): reply=reply[:-1]+bytes([reply[-1]^1])
            if case=="cm_reset": reply=frame(16,0,99)
            if case=="cm_seq": reply=data(c,2)
            if case=="cm_wrong": reply=data(c,session=12)
            if case=="cm_short": reply=data(bytes.fromhex("404000051d00"))
            if case=="cm_bound": reply=data(bytes.fromhex("4040ffff1d00"))
            if case=="cm_magic": reply=data(b"xx"+c[2:])
            if (case=="cm_repeat" and self.syn_writes==2) or case=="cm_twice": reply=self.saved_syn
            if case=="cm_changed":
                reply=frame(192,254,99,self.saved_syn[9:-1])
            chunks=[reply] if not split else [reply[:1],reply[1:8],reply[8:17],reply[17:]]
            for chunk in chunks:
                self.ssl.send(chunk)
                self._drain_ssl()
            return
        assert self.syn_writes==1
        cfg=struct.pack(">BBHHH5B",1,4,1024,0,0,0,0,10,0,CONTROL_VERSION)
        assert pt == marker+frame(128,99,0,cfg)
        case=self.case
        if case=="syn_timeout": return
        descriptors=bytes([10,0,CONTROL_VERSION,11,2,1,12,1,2])
        if case=="syn_duplicate": descriptors+=bytes([11,1,2])
        if case=="syn_partial_desc": descriptors+=b"x"
        if case=="syn_no_desc": descriptors=b""
        if case=="cm_v1": descriptors=bytes([10,0,1])
        if case=="cm_v2": descriptors=bytes([10,0,2])
        if case=="cm_id": descriptors=bytes([15,0,CONTROL_VERSION])
        body=struct.pack(">BBHHHBB",1,0 if case=="syn_window" else 4,4096,0,0,0,0)+descriptors
        reply=frame(192,255,98 if case=="syn_wrong_ack" else 99,body)
        self.saved_syn=reply
        if case=="cm_merged": reply+=frame(64,0,99,bytes.fromhex("404000061d00"),session=10)
        if case=="syn_reset": reply=frame(16,255,99)
        if case=="syn_oversize": reply=frame(192,255,99,override=65535)
        if case=="syn_header": reply=reply[:8]+bytes([reply[8]^1])+reply[9:]
        if case=="syn_checksum": reply=reply[:-1]+bytes([reply[-1]^1])
        if case=="syn_truncated": reply=reply[:-1]
        if case=="syn_marker_only": reply=marker
        if case=="syn_bad_marker": reply=marker[:-1]+b"x"+reply
        if case in ("syn_marker","syn_split"): reply=marker+reply
        chunks=[reply] if case!="syn_split" else [reply[:1],reply[1:5],reply[5:11],reply[11:17],reply[17:]]
        for chunk in chunks:
            self.ssl.send(chunk)
            self._drain_ssl()

    def on_usb_out(self, pkt):
        proto = struct.unpack_from(">I", pkt, 0)[0]
        if proto == 2:
            assert pkt == header(2, 17, 0, 0xFFFF) + b"\x07"
            self.setup_seen = True
            return
        assert proto == 6 and self.setup_seen
        sport, dport, pseq, pack, doff_byte, flags = struct.unpack_from(">HHIIBB", pkt, 16)
        # The two TLS streams share transport counters, never TCP state.
        if KTLS and self.remote == 62078:
            self.host_mux += 1
            assert struct.unpack_from(">H", pkt, 12)[0] == self.host_mux
            if dport == 32123:
                assert self.kit_seen and self.tls_handshook and self.tcp_open and not self.stop_seen
                assert sport == self.sport + 1
                if flags & 2:
                    self.svc_request_count += 1
                    assert self.svc_request_count == 1
                    child = LockdownServer.__new__(LockdownServer)
                    child.__dict__.update(self.__dict__)
                    self.service = child
                    child.remote, child.srv_seq = 32123, 0x11221122
                    child.rx_buf, child.ssl, child.tls_handshook = bytearray(), None, False
                    child.first_random = None
                    child.case = {"svc_wrong_key":"wrong_server_key", "svc_bad_cert":"bad_server_cert"}.get(self.case,self.case)
                    if self.case == "svc_interleave":
                        self._emit_tcp(0x10)
                    if self.case in ("svc_refused", "svc_timeout"):
                        child.tcp_open = False
                        if self.case == "svc_refused":
                            child.sport = sport
                            child._emit_tcp(4)
                            self.mux = child.mux
                        return
                child = self.service
                assert child is not None
                child.mux = self.mux
                child.on_usb_out(pkt)
                self.mux = child.mux
                if self.case == "svc_interleave" and flags & 4:
                    child._emit_tcp(0x10)
                    self.mux = child.mux
                return
        assert dport == self.remote
        self.last_cli_mux = struct.unpack_from(">H", pkt, 12)[0]
        payload = pkt[16 + 4 * (doff_byte >> 4) :]
        if flags & 2:
            self.sport = sport
            self.cli_seq = pseq + 1
            self.tcp_open = True
            self.buid_set = False
            self.ssl = None
            self.tls_handshook = False
            self.rx_buf.clear()
            self._emit_tcp(0x12)
            if self.remote != 62078:
                self._build_ssl(self.paired_record)
            return
        if flags & 4:
            assert sport == self.sport
            self.tcp_open = False
            return
        assert sport == self.sport and self.tcp_open
        if not payload:
            return
        self.cli_seq = (self.cli_seq + len(payload)) & 0xFFFFFFFF
        if self.case == "tiny_frames" and self.ssl is None:
            self._emit_tcp(0x10)
        if self.ssl is not None:
            if self.first_random is None and payload[:1]==b"\x16":
                self.first_random=payload[11:43]
            if self.remote!=62078 and self.case=="svc_stall":
                return
            self.ssl.bio_write(payload)
            if not self.tls_handshook:
                try:
                    self.ssl.do_handshake()
                    self.tls_handshook = True
                    assert self.ssl.get_peer_certificate(as_cryptography=True) is not None
                except SSL.WantReadError:
                    pass
                except SSL.Error:
                    self._drain_ssl()
                    return
                self._drain_ssl()
            if self.tls_handshook:
                while True:
                    try:
                        pt = self.ssl.recv(8192)
                    except SSL.ZeroReturnError:
                        if not self.server_closed:
                            if self.remote!=62078 and self.case=="svc_no_close":
                                break
                            self.ssl.shutdown()
                            self.server_closed = True
                            self._drain_ssl()
                            self._emit_tcp(0x11)
                        break
                    except SSL.WantReadError:
                        break
                    if not pt:
                        break
                    if ISYN and self.remote != 62078:
                        self.on_link49(pt)
                        continue
                    assert self.remote == 62078, "unexpected application payload on CarKit"
                    self.rx_buf.extend(pt)
                    while len(self.rx_buf) >= 4:
                        n = struct.unpack_from(">I", self.rx_buf, 0)[0]
                        if len(self.rx_buf) < 4 + n:
                            break
                        body = bytes(self.rx_buf[4 : 4 + n])
                        del self.rx_buf[: 4 + n]
                        self._handle_tls_plist(plistlib.loads(body))
        else:
            self.rx_buf.extend(payload)
            while len(self.rx_buf) >= 4:
                n = struct.unpack_from(">I", self.rx_buf, 0)[0]
                if len(self.rx_buf) < 4 + n:
                    break
                body = bytes(self.rx_buf[4 : 4 + n])
                del self.rx_buf[: 4 + n]
                self._handle_plist(plistlib.loads(body))


def ncm617_mac(case):
    if NEXT637:
        return bytes.fromhex("021122334488")
    if NEXT620:
        return bytes.fromhex("021122334466" if MODE617 == 1 else "021122334488")
    return NCM65_LOCAL_MAC if case in ("post_proactive", "post_push") else bytes.fromhex("021122334466")


class MockPairDriver(Receive):
    size, opened, finished = SIZE_46, OPEN_46, DONE_46

    def __init__(self, p, s_mode, pair_case, pre_blob, server):
        self.s = s_mode
        self.pair_case = pair_case
        old_case = p.case
        p.case = s_mode
        try:
            super().__init__(p)
        finally:
            p.case = old_case
        if NEXT644:
            self.alt = {4: 0, 6: 0}
            if self.active5:
                self.data[5] = self.data[5].replace(bytes([6, 36, 26, 0, 1, 17]), bytes([6, 36, 26, 0, 1, 187]))
        if NEXT646:
            p.write(SCRATCH + 4 * 30, p.stub("intr"))
            self.ncm646_set_input = []
            self.ncm646_set_filter = []
            self.ncm646_int_pipe = False
            self.ncm646_int_pending = None
            self.ncm646_int_queue = [
                bytes.fromhex("a100010004000000"),
                bytes.fromhex("a12a00000300080000e1f50500e1f505"),
            ]
        self.pre_blob = pre_blob
        self.server = server
        self.handles = set()
        self.pending = None
        self.phase = "version"
        self.allocated_work = None
        self.ncm_pipes = set()
        self.ncm_borrow_reads = 0
        self.ncm_buf = None
        self.ncm_iface3_alt = 0
        self.ncm_opened = False
        self.ncm3_opened = False
        self.ncm_in = [ncm65_ns(), ncm65_syn()] if NEXT65 else []
        if NEXT637:
            self.ncm_in = []
        elif NEXT614:
            self.ncm_in = [ncm65_syn(), ncm65_tcp_info_request()]
        elif NEXT613:
            self.ncm_in = [ncm65_mdns_query("_companion-link._tcp.local", 12),
                           ncm65_ns(), ncm65_syn()]
        elif NEXT610:
            self.ncm_in = [ncm65_mdns_query("_companion-link._tcp.local", 12),
                           ncm65_ns(), ncm65_syn(), ncm65_na_phone(), ncm65_echo_reply_phone()]
        elif NEXT69:
            self.ncm_in = [ncm65_ns(), ncm65_syn()]
        elif NEXT68:
            self.ncm_in = [
                ncm65_mdns_query("_services._dns-sd._udp.local", 12),
                ncm65_mdns_query("_carplay-ctrl._tcp.local", 12),
                ncm65_mdns_query("_companion-link._tcp.local", 12),
                ncm65_ns(), ncm65_syn()]
        elif NEXT67:
            self.ncm_in = [ncm65_mdns_query(), ncm65_mdns_query_raop(), ncm65_ns(), ncm65_syn()]
        elif NEXT66:
            self.ncm_in.insert(0, ncm65_mdns_query())
        self.ncm_out = []
        if NEXT617:
            self.ncm_out_attempts = 0
            self.ncm_in_attempts = 0
            self.ncm_alt_steps = []
            if NEXT637:
                self.peer637 = Peer637(getattr(self.p, "network_case", "normal"), hold_syn=NEXT64X, local_ip=LOCAL647 if NEXT647 else LOCAL637, inject_nonip=NEXT647)
                if NEXT64X:
                    self.server.on_start_sent = self.peer637.release_syn
                return
            # Neither a SYN for a different host nor a SYN-ACK is a new
            # connection to this receiver. A valid SYN and /info follow.
            self.ncm_in[:0] = [
                ncm65_syn(dst=NCM65_LOCAL_IP[:-1] + b"\x03"), ncm65_syn(flags=0x12)
            ]
            self.ncm_in = [
                block[:30] + ncm617_mac(pair_case) + block[36:] for block in self.ncm_in
            ]
            if pair_case in ("ncm617_timeout", "retry628"):
                self.ncm_in.clear()

    def ncm617_call(self, u, name, args):
        # The outer Receive model owns IN 0x87. Never let the inner probe
        # reopen/close it or conflate the post-mux checks with NCM traffic.
        a, b, c, d, e, f, g, h, i = args
        case = self.pair_case

        def transfer(kind, ptr=0, data=b"", count=None):
            assert self.pending is None and not self.op
            self.pending = (kind, ptr, data, len(data) if count is None else count)
            self.begin, self.aborted = self.time, False
            return 99

        if NEXT628 and not NEXT637 and name == "open" and self.handles and not self.pending:
            endpoint = bytes(u.mem_read(b, 7))
            ep = endpoint[2]
            assert a == 1234 and self.alt[3] == 1
            if NEXT629:
                if ep == 0x87:
                    # Outer port22 already owns 0x87 IN; WinCE rejects a
                    # duplicate open on the same endpoint.
                    assert self.pipe and 0x87 not in self.ncm_pipes
                    return 0
                if ep == 0x05:
                    assert endpoint == bytes([7, 5, ep, 2, 0, 2, 0]) and ep not in self.ncm_pipes
                    if case == "ncm617_open_fail":
                        return 0
                    self.ncm_pipes.add(ep)
                    return ep
                return None
            if ep in (0x87, 0x05):
                assert endpoint == bytes([7, 5, ep, 2, 0, 2, 0]) and ep not in self.ncm_pipes
                if ep == 0x05 and case == "ncm617_open_fail":
                    return 0
                self.ncm_pipes.add(ep)
                return ep
        if name == "open" and (self.pipe or (NEXT644 and self.allocated and (self.handles or self.alt == {4: 0, 6: 0}))):
            endpoint = bytes(u.mem_read(b, 7))
            ep = endpoint[2]
            assert a == 1234 and (NEXT644 or self.alt[3] == 1)
            if ep in (0x85, 4):
                assert ep not in self.handles
                self.handles.add(ep)
                return ep
            assert self.handles == {0x85, 4} and self.server.service.start_writes == 0
            if NEXT646 and ep == 0x87:
                assert endpoint[0] == 7 and endpoint[1] == 5 and (endpoint[3] & 3) == 3, endpoint
                assert not self.ncm646_int_pipe
                self.ncm646_int_pipe = True
                return 0x87
            assert endpoint == bytes([7, 5, ep, 2, 0, 2, 0])
            assert ep in ((5,) if NCM_DATA_IF == 3 else (0x88, 6)), ep
            assert self.alt[NCM_DATA_IF] == (1 if NEXT644 else int(NCM_DATA_IF == 5))
            assert ep not in self.ncm_pipes
            if ep in (5, 6) and (case == "ncm617_open_fail" or (NEXT637 and self.peer637.mode == "open_fail")):
                return 0
            self.ncm_pipes.add(ep)
            return ep

        if name == "close" and self.handles:
            assert not self.pending
            if NEXT646 and a == 0x87:
                assert self.ncm646_int_pipe and self.ncm646_int_pending is None
                self.ncm646_int_pipe = False
                return 1
            if a in self.handles:
                if not NEXT628:
                    assert not self.ncm_pipes and self.alt == {3: 1, 5: 0}
                self.handles.remove(a)
            else:
                self.ncm_pipes.remove(a)
            return 1

        if not self.handles:
            return None

        if name in ("getAlt", "setAlt"):
            assert (a, b, c, d, e) == (1234, 0, 0, 0x100, NCM_DATA_IF) and not self.ncm_pipes
            self.ncm_alt_steps.append((name, f if name == "setAlt" else self.alt[NCM_DATA_IF]))
            if name == "getAlt":
                return transfer("ncm_ctl", f, bytes([self.alt[NCM_DATA_IF]]))
            assert f == 1 - self.alt[NCM_DATA_IF]
            self.alt[NCM_DATA_IF] = f
            return transfer("ncm_ctl")

        if name == "desc":
            assert (a, b, c) == (1234, 0, 0)
            if case == "post_proactive" and not NEXT620:
                return 0
            if e == 2:
                assert d == 0x180 and g == 0
                cfg = bytearray(self.data[f])
                if cfg[5] == (6 if NEXT644 else 5):
                    # Different iMACAddress indices prove both modes use ctrlIF 2/3.
                    key = bytes([13, 0x24, 15])
                    cfg[cfg.index(key) + 3] = 7
                    cfg[cfg.rindex(key) + 3] = 9
                assert h in (9, len(cfg))
                return transfer("ncm_desc", i, bytes(cfg[:h]))
            assert (d, e, g) == (0x380, 3, 0x0409)
            assert f == 7 or ((NEXT619 or NEXT637) and f == 9)
            value = "0211223344" if case == "post_push" else "021122334466"
            if NEXT620:
                value = "021122334488" if NEXT644 else ("021122334466" if f == 7 or case == "mac_same" else "021122334488")
                if case == "mac_invalid" and f == 9:
                    value = "0211223344"
                if case == "mac_io" and f == 7:
                    return 0
            elif (NEXT619 or NEXT637) and f == 9:
                value = "02:11:22:33:44:66" if case == "ncm617_timeout" else "021122334488"
            data = bytes([len(value)*2+2, 3]) + value.encode("utf-16le")
            assert h >= len(data)
            return transfer("ncm_desc", i, data)

        if name == "bulk":
            if a in self.handles:
                if self.server.service and self.server.service.start_writes:
                    assert self.ncm_pipes or NEXT628 or self.server.service.start_writes == 3
                if NEXT637 and self.peer637.pending:
                    self.peer637.overlap += 1
                return self.bulk46(u, args)
            if NEXT637 and a in (0x88, 0x06):
                assert self.ncm_pipes == {0x88,6} and (NEXT64X or self.server.service.start_writes)
                return self.peer637.submit(u,args,self.time)
            assert NEXT627 or self.server.service.start_writes > 0
            assert (b, c, g) == (0, 0, 0) and self.ncm_buf and self.pipe
            if NEXT629:
                assert self.ncm_pipes == {0x05}, self.ncm_pipes
            else:
                assert self.ncm_pipes == ({0x87, 0x05} if NEXT628 else ({5} if NCM_DATA_IF == 3 else {0x88, 6}))
            if d == 0x380:
                assert (a, e, f) == (95 if NEXT629 else (0x87 if NEXT628 else (95 if NCM_DATA_IF == 3 else 0x88)), 32768, self.ncm_buf), (a, e, f)
                if NEXT629:
                    assert self.pipe and 95 not in self.ncm_pipes and 95 not in self.handles
                    self.ncm_borrow_reads += 1
                self.ncm_in_attempts += 1
                if not self.ncm_in:
                    return transfer("ncm_wait_in")
                return transfer("ncm_in", f, self.ncm_in.pop(0))
            assert d == 0x100 and a == (0x05 if NEXT628 else (5 if NCM_DATA_IF == 3 else 6))
            payload = bytes(u.mem_read(f, e))
            ncm65_validate_out(payload)
            at = struct.unpack_from("<H", payload, 20)[0]
            assert payload[at+6:at+12] == ncm617_mac(case)
            self.ncm_out_attempts += 1
            if case == "ncm617_timeout":
                return transfer("ncm_wait_out")
            if NEXT621 and payload[at+20] == 58:
                ic = payload[at+54:]
                if ic[0] == 135:
                    assert ic[24:26] == bytes([1, 1])
                if ic[0] == 128 and ic[4:6] == b"\x12\x34" and case in ("reply621", "mux627"):
                    # Independent synthetic replies: changed source, unsolicited NA,
                    # wrong sequence, wrong payload, duplicate and correct replies.
                    def reply(body, ip=NCM65_PHONE_IP, mac=NCM65_PHONE_MAC):
                        check = ncm65_checksum(ip, NCM65_LOCAL_IP, 58, body[:2]+bytes(2)+body[4:])
                        header = struct.pack(">IHBB", 6 << 28, len(body), 58, 255)
                        return ncm65_block(ncm617_mac(case)+mac+bytes([134, 221])+header+ip+
                                           NCM65_LOCAL_IP+body[:2]+struct.pack(">H", check)+body[4:])
                    na = ncm65_na_phone()[84:]
                    echo = bytes([129])+ic[1:]
                    assert ic[6:8] == bytes([0, getattr(self, "probe_seq", 0)+1])
                    self.probe_seq = ic[7]
                    self.ncm_in.extend([
                        reply(na[:4]+bytes(4)+na[8:]),
                        reply(na, NCM65_PHONE_IP[:-1]+bytes([9]), bytes([2])*6),
                        reply(na), reply(na),
                        reply(echo[:7]+bytes([99])+echo[8:]),
                        reply(echo[:-1]+bytes([echo[-1]^1])),
                        reply(echo), reply(echo)])
                    if NEXT623 and ic[7] == 2 and not NEXT628:
                        announcement = next(b for b in self.ncm_out if b[struct.unpack_from("<H", b, 20)[0]+20] == 17)
                        off, size = struct.unpack_from("<HH", announcement, 20)
                        frame = announcement[off:off+size]
                        def external(dns):
                            dst = frame[38:54]
                            udp = struct.pack(">4H", 5353,5353,len(dns)+8,0)+dns
                            check = ncm65_checksum(NCM65_PHONE_IP,dst,17,udp)
                            ip = struct.pack(">IHBB",6<<28,len(udp),17,255)+NCM65_PHONE_IP+dst
                            return ncm65_block(frame[:6]+NCM65_PHONE_MAC+frame[12:14]+ip+udp[:6]+struct.pack(">H",check)+dns)
                        def compressed(service, ttl=120):
                            labels = b"".join(bytes([len(x)])+x for x in [service,b"_tcp",b"local"])+bytes(1)
                            return (struct.pack(">6H",0,0x8400,0,1,0,0)+labels+
                                    struct.pack(">HHIH",12,1,ttl,4)+bytes([1,65,192,12]))
                        frames = [announcement,
                            ncm65_block(frame[:6]+NCM65_PHONE_MAC+frame[12:]),
                            external(frame[62:]), external(frame[62:-1]),
                            external(compressed(b"_CARPLAY-CTRL")),
                            external(compressed(b"_companion-link")),
                            external(compressed(b"_raop",0))]
                        if NEXT626:
                            frames += [external(compressed(b"_hap")),
                                       external(compressed(b"_hap",0))]
                        self.ncm_in.extend(frames)
            self.ncm_out.append(payload)
            return transfer("ncm_out", count=e)

        return None

    def bulk46(self, u, args):
        a, b, c, d, e, f, g, _, _ = args
        if NEXT616:
            assert self.pipe or NEXT644
        elif NEXT615:
            assert self.pipe and self.alt[3] == 1
        elif NEXT612:
            assert self.handles == {133, 4} and self.pipe and self.alt[3] == 1
        else:
            assert self.handles == {133, 4} and self.pipe and self.alt == {3: 1, 5: 0}
        assert not self.op and not self.pending and b == c == g == 0
        if a == 4:
            assert d == 256 and f == RX
            pkt = bytes(u.mem_read(f, e))
            if self.phase == "version":
                assert pkt == struct.pack(">5I", 0, 20, 2, 0, 0)
                self.phase = "versionReply"
            else:
                self.server.on_usb_out(pkt)
            self.pending = ("out", f, b"", e)
        else:
            assert a in ((95, 133, 4) if NEXT615 else (133,)) and (d, e) == (0x380, 512)
            assert f == RX + (20 if self.phase == "versionReply" else 512)
            if self.phase == "versionReply":
                data = struct.pack(">5I", 0, 20, 2, 0, 0)
                self.phase = "mux"
            elif self.server.out_frames:
                data = self.server.out_frames.pop(0)
            else:
                data = b""
            self.pending = ("in", f, data, len(data))
        self.begin = self.time
        self.aborted = False
        return 99

    def next_result(self, before, out, rc):
        if NEXT644:
            assert self.ntb == [3, 5] and self.alt == {4: 0, 6: 0}, (self.ntb, self.alt)
            saved_ntb, saved_alt = self.ntb, self.alt
            self.ntb, self.alt = [2, 4], {3: 0, 5: 0}
            try:
                return super().next_result(before, out, rc)
            finally:
                self.ntb, self.alt = saved_ntb, saved_alt
        return super().next_result(before, out, rc)

    def run(self, u, name, args):
        a, b, c, *_ = args
        if NEXT644 and name == "getmode" and bytes(u.mem_read(args[4], 1)) == b"\xa1":
            from driver.iphone.mock20 import BUF
            assert self.active5 and not self.live and self.owned and len(self.ntb) < 2
            assert self.calls == ["desc"] * 12 + ["getmode"]
            assert args[:7] == (1234, 0, 0, 0x180, BUF + 1024, BUF, 0)
            idx = 3 + 2 * len(self.ntb)
            assert bytes(u.mem_read(args[4], 8)) == bytes([161, 128, 0, 0, idx, 0, 28, 0])
            assert not any(u.mem_read(args[5], 28))
            self.ntb.append(idx)
            self.reply = struct.pack("<HHIHHHHIHHHH", *self.params)
            self.live = True
            self.wait = False
            self.begin = self.time
            return 82
        if NEXT644 and name == "LocalAlloc" and b == 32768 and not self.allocated:
            assert self.active5 and a == 64 and self.ntb == [3, 5], self.ntb
            self.allocated = True
            u.mem_write(RX, bytes(b) + b"DONE")
            return RX
        if NEXT646 and a == 98 and name in ("abort", "complete", "release", "status"):
            assert self.ncm646_int_pending is not None
            ptr, data, begin = self.ncm646_int_pending
            if name == "abort":
                assert data is None
                self.ncm646_int_pending = (ptr, b"", begin - 5)
                return 1
            if name == "complete":
                return int(data is not None and self.time - begin >= 5)
            if name == "status":
                assert data is not None
                if data:
                    u.mem_write(ptr, data)
                self.p.write(args[1], len(data))
                self.p.write(args[2], 0)
                return 1
            assert data is not None
            self.ncm646_int_pending = None
            return 1
        if NEXT646 and name == "intr":
            ep_h, b_cb, c_ctx, flags, n_len, ptr, g_phys = args[:7]
            assert ep_h == 0x87 and self.ncm646_int_pipe and self.ncm646_int_pending is None
            assert (b_cb, c_ctx, g_phys) == (0, 0, 0) and flags == 0x380 and 8 <= n_len <= 64
            data = self.ncm646_int_queue.pop(0) if self.ncm646_int_queue else None
            if data is not None:
                assert len(data) <= n_len
            self.ncm646_int_pending = (ptr, data, self.time)
            return 98
        if NEXT646 and name == "getmode" and self.handles and bytes(u.mem_read(args[4], 1)) == b"\x21":
            setup = bytes(u.mem_read(args[4], 8))
            assert args[:4] == (1234, 0, 0, 0x100) and args[6] == 0
            req = setup[1]
            wval, widx, wlen = struct.unpack_from("<HHH", setup, 2)
            assert widx == 3, (req, wval, widx, wlen)
            if req == 0x86:
                assert wval == 0 and wlen == 8 and args[5] != 0
                payload = bytes(u.mem_read(args[5], 8))
                assert payload == bytes([0xFC, 0x7F, 0, 0, 0, 0, 0, 0]), payload
                self.ncm646_set_input.append((widx, payload))
            elif req == 0x43:
                assert wval == 0x000E and wlen == 0 and args[5] == 0
                self.ncm646_set_filter.append((widx, wval))
            else:
                raise AssertionError(f"Unexpected CDC-NCM request 0x{req:02x}")
            assert self.pending is None and not self.op
            self.pending = ("ncm_ctl", 0, b"", wlen)
            self.begin, self.aborted = self.time, False
            return 99
        if NEXT637 and a == Peer637.handle and name in ("abort","complete","release","status"):
            return self.peer637.event(self,u,name,args)
        if NEXT617 and name in ("getAlt", "setAlt", "open", "close", "bulk", "desc"):
            result = self.ncm617_call(u, name, args)
            if result is not None:
                return result
        if NEXT644 and name == "open" and not self.handles and not self.pipe:
            ep = bytes(u.mem_read(b, 7))
            assert a == 1234 and self.alt[self.iface] == 1
            assert ep == bytes([7, 5, 136 if self.iface == 4 else 137, 2, 0, 2, 0]), (self.iface, ep)
            self.pipe = True
            return 95
        if NEXT616 and not NEXT617 and name in ("desc", "descriptor") and self.ncm3_opened:
            return 0
        if NEXT616 and not NEXT617 and name in ("setAlt", "getAlt") and self.pipe:
            if name == "getAlt":
                u.mem_write(args[5], bytes([self.alt.get(args[4], 0)]))
            else:
                e, f = args[4], args[5]
                if e in self.alt:
                    self.alt[e] = f
            self.pending = ("ncm_ctl", 0, b"", 0)
            self.begin = self.time
            self.aborted = False
            return 99
        if NEXT616 and not NEXT617 and name == "close":
            if a in (4, 133):
                self.handles.discard(a)
                if not self.handles:
                    self.pipe = False
            return 1
        if NEXT616 and not NEXT617 and name == "open" and a == 1234:
            ep = bytes(u.mem_read(b, 7))
            if ep[2] == 0x87:
                self.ncm3_opened = True
                return 95
            if ep[2] == 0x85:
                self.handles.add(133)
                self.pipe = True
                return 133
            if ep[2] == 0x04:
                self.handles.add(4)
                return 4
            if ep[2] == 0x05:
                self.ncm_pipes.add(201)
                return 201
            if ep[2] == 0x88:
                return 202
            if ep[2] == 0x06:
                return 203
        if NEXT616 and not NEXT617 and name == "bulk":
            if a == 95:
                assert not self.pending
                data = self.ncm_in.pop(0) if self.ncm_in else b""
                self.pending = ("ncm_in", args[5], data, len(data))
                self.begin = self.time
                self.aborted = False
                return 99
            if a == 201:
                assert not self.pending
                payload = bytes(u.mem_read(args[5], args[4]))
                ncm65_validate_out(payload)
                self.ncm_out.append(payload)
                self.pending = ("ncm_out", 0, b"", len(payload))
                self.begin = self.time
                self.aborted = False
                return 99
            if a in (202, 203):
                assert not self.pending
                self.pending = ("ncm_in", args[5], b"", 0)
                self.begin = self.time
                self.aborted = False
                return 99
            if a in (4, 133):
                return self.bulk46(u, args)
        if NEXT615 and not NEXT616 and name == "setAlt":
            assert a == 1234 and not self.pending
            e, f = args[4], args[5]
            if e == 3 and f == 1:
                self.alt[3] = 1
                self.ncm_iface3_alt = 1
            elif e == 3 and f == 0 and self.ncm_opened:
                self.ncm_iface3_alt = 0
            elif e in self.alt:
                self.alt[e] = f
            self.pending = ("ncm_ctl", 0, b"", 0)
            self.begin = self.time
            self.aborted = False
            return 99
        if NEXT615 and not NEXT616 and name == "getAlt" and self.ncm_opened:
            return 0
        if NEXT615 and not NEXT616 and name == "close":
            return 1
        if NEXT65 and name == "LocalAlloc" and a == 0x40 and b == 32768 and self.handles and self.ncm_buf is None:
            u.mem_map(0xA00000, 0x8000)
            u.mem_write(0xA00000, bytes(32768))
            self.ncm_buf = 0xA00000
            return self.ncm_buf
        if NEXT65 and name == "LocalFree" and self.ncm_buf and a == self.ncm_buf:
            if NEXT617:
                assert not any(u.mem_read(a, 32768)), "NCM buffer not cleared"
                u.mem_unmap(a, 0x8000)
            self.ncm_buf = None
            return 0  # WinCE LocalFree: NULL on success
        if NEXT617 and self.ncm_buf:
            if name == "LocalAlloc" and a == 0x40 and b == 4096:
                u.mem_map(0xA08000, 4096)
                return 0xA08000
            if name == "LocalFree" and a == 0xA08000:
                u.mem_unmap(a, 4096)
                return 0
        if NEXT614 and name == "LocalAlloc" and a == 0x40 and b == 4096 and self.ncm_buf:
            return self.ncm_buf + 0x4000
        if NEXT614 and name == "LocalFree" and self.ncm_buf and a == self.ncm_buf + 0x4000:
            return 1
        if NEXT615 and not NEXT616 and name == "setAlt" and len(args) >= 6 and args[4] == 3 and args[5] == 1 and self.pipe:
            assert a == 1234 and not self.pending
            self.ncm_iface3_alt = 1
            self.pending = ("ncm_ctl", 0, b"", 0)
            self.begin = self.time
            self.aborted = False
            return 99
        if NEXT615 and not NEXT616 and name == "setAlt" and len(args) >= 6 and args[4] == 3 and args[5] == 0 and self.ncm_opened:
            assert a == 1234 and not self.pending
            self.ncm_iface3_alt = 0
            self.pending = ("ncm_ctl", 0, b"", 0)
            self.begin = self.time
            self.aborted = False
            return 99
        if NEXT65 and not NEXT615 and name == "setAlt" and len(args) >= 6 and args[4] == 5:
            assert a == 1234 and not self.pending
            self.alt[5] = args[5]
            self.pending = ("ncm_ctl", 0, b"", 0)
            self.begin = self.time
            self.aborted = False
            return 99
        if NEXT615 and not NEXT616 and name == "open" and a == 1234:
            ep = bytes(u.mem_read(b, 7))
            if ep[2] in (0x85, 0x04):
                addr = 133 if ep[2] == 0x85 else 4
                self.handles.add(addr)
                self.pipe = True
                return addr
            if ep[2] not in (0x87, 0x05):
                addr = 133 if 133 not in self.handles else 4
                self.handles.add(addr)
                self.pipe = True
                return addr
        if NEXT65 and name == "open" and a == 1234:
            ep = bytes(u.mem_read(b, 7))
            if NEXT615 and not NEXT616 and ep[2] in (0x87, 0x05):
                assert self.alt[3] == 1 and not self.pending
                self.ncm_iface3_alt = 1
                self.ncm_opened = True
                h = 200 if ep[2] == 0x87 else 201
                self.ncm_pipes.add(h)
                return h
            if not NEXT615 and ep[2] in (0x88, 0x06):
                assert self.alt[5] == 1 and not self.pending
                h = 200 if ep[2] == 0x88 else 201
                self.ncm_pipes.add(h)
                return h
        if NEXT65 and name == "close" and a in self.ncm_pipes:
            self.ncm_pipes.remove(a)
            return 1
        if NEXT65 and name == "bulk" and a in (200, 201):
            assert not self.pending
            if a == 200:
                data = self.ncm_in.pop(0) if self.ncm_in else b""
                self.pending = ("ncm_in", args[5], data, len(data))
            else:
                payload = bytes(u.mem_read(args[5], args[4]))
                if NEXT611:
                    ncm65_validate_out(payload)
                self.ncm_out.append(payload)
                self.pending = ("ncm_out", 0, b"", len(payload))
            self.begin = self.time
            self.aborted = False
            return 99
        if name == "LocalAlloc" and b > 32768:
            self.allocated_work = (0x800000, b)
            u.mem_map(0x800000, ((b + 4095) // 4096) * 4096)
            u.mem_write(0x800000, bytes(b))
            return 0x800000
        if name == "LocalFree" and self.allocated_work and a == self.allocated_work[0]:
            wptr, wsize = self.allocated_work
            assert not any(u.mem_read(wptr, wsize)), "Pair46Work was not wiped before LocalFree!"
            self.allocated_work = None
            return 0
        if name == "open" and self.pipe:
            addr = 4 if self.handles else 133
            self.handles.add(addr)
            return addr
        if NEXT615 and not NEXT616 and name == "close" and a in (4, 95, 133):
            self.handles.discard(a)
            return 1
        if name == "close" and a in self.handles:
            self.handles.remove(a)
            return 1
        if NEXT615 and not NEXT616 and name == "bulk" and a in (4, 95, 133):
            return self.bulk46(u, args)
        if name == "bulk" and a in self.handles:
            return self.bulk46(u, args)
        if self.pending:
            kind, ptr, data, n = self.pending
            if name == "GetTickCount":
                return self.time & 0xFFFFFFFF
            if name == "Sleep":
                if NEXT627 and kind == "ncm_wait_in":
                    self.time += 200
                elif NEXT627 and kind == "ncm_wait_out":
                    self.time += 300
                elif NEXT627 and kind == "in" and self.phase == "mux" and not data:
                    self.time += 15
                else:
                    self.time += a
                return 0
            assert a == 99
            wait = kind == "in" and self.phase == "mux" and not data
            if NEXT617 and kind in ("ncm_wait_in", "ncm_wait_out"):
                wait = True
                if name == "abort":
                    assert self.time - self.begin == (200 if kind == "ncm_wait_in" else 300)
                if name == "release":
                    assert self.aborted
            if name == "complete":
                return int(not wait and self.time - self.begin >= 5)
            if name == "abort":
                self.aborted = True
                return 1
            if name == "release":
                self.pending = None
                return 1
            assert name == "status" and not wait
            if data:
                u.mem_write(ptr, data)
            self.p.write(b, n)
            self.p.write(c, 0)
            return 1
        if name == "Sleep" and not self.pending:
            if self.p.current in (5, 6):
                self.time += (
                    5000
                    if self.pair_case in ("locked_timeout", "pending_timeout")
                    and self.phase == "mux"
                    else a
                )
                return 0
            return super().run(u, name, args)
        if name == "GetTickCount":
            return self.time & 0xFFFFFFFF
        if name == "bulk":
            assert KIT and self.server.stop_seen and self.server.kit_seen and not self.handles
            assert not self.server.tcp_open and not self.pending
            self.case={"kit_idle":"idle","kit_silent":"silent","kit_badntb":"signature"}.get(self.pair_case,"two")
            if NEXT617:
                self.case = "silent"
        if name=="LocalFree" and a==RX and KIT:
            assert not any(u.mem_read(RX,32768))
        if NEXT615 and not NEXT616 and name in ("getAlt","setAlt","open","close","bulk"):
            return 0
        ret = super().run(u, name, args)
        if name == "getmode" and bytes(u.mem_read(args[4], 2)) == b"\xc0\x45":
            self.reply = getattr(self, "mode_reply", self.reply)
        return ret


class DllRunner(Pair):
    def __init__(self, base, case, pre_blob, wrong_cert_pair=None):
        self.case = case
        self.cpu = u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.calls = {}
        self.active = set()
        self.visited = []
        u.mem_map(API, 4096)
        u.mem_map(STACK - 65536, 65536)
        u.mem_map(MAPPING, 20480 if NEXT668 else 16384 if MFI else 8192)
        u.mem_map(SCRATCH, 65536)
        p = pefile.PE(data=DRIVER_PATH.read_bytes())
        if base != p.OPTIONAL_HEADER.ImageBase:
            p.relocate_image(base)
        u.mem_map(base, p.OPTIONAL_HEADER.SizeOfImage)
        u.mem_write(base, p.get_memory_mapped_image())
        lib, = p.DIRECTORY_ENTRY_IMPORT
        for s in lib.imports:
            self.write(s.address, self.stub(s.name.decode()))
        symbol, = p.DIRECTORY_ENTRY_EXPORT.symbols
        self.attach = base + symbol.address
        u.mem_write(
            SCRATCH,
            tl.words(172) + bytes(24) + tl.words(self.stub("lookup")) + bytes(20) + tl.words(self.stub("info")),
        )
        self.server = LockdownServer(case, wrong_cert_pair=wrong_cert_pair)
        self.server.on_stop_callback = lambda: u.mem_write(MAPPING + 980, tl.words(1))
        self.pre_blob = pre_blob
        self.io = MockPairDriver(self, "io_sw_pair", case, pre_blob, self.server)
        u.hook_add(UC_HOOK_CODE, self.hook, begin=API, end=END - 4)
        assert self.call(base + p.OPTIONAL_HEADER.AddressOfEntryPoint, base, 1, 0) == 1
        self.current = 3
        self.interfaces = {}

    def stub(self, s):
        for addr, name in self.calls.items():
            if name == s:
                return addr
        return super().stub(s)

    def call(self, addr, *args):
        u = self.cpu
        for i, x in enumerate(args):
            if i < 4:
                u.reg_write(UC_ARM_REG_R0 + i, x)
            else:
                self.write(STACK - 128 + 4 * (i - 4), x)
        u.reg_write(UC_ARM_REG_SP, STACK - 128)
        u.reg_write(UC_ARM_REG_LR, END)
        u.emu_start(addr, END, timeout=60000000)
        assert u.reg_read(UC_ARM_REG_PC) == END, self.case
        return u.reg_read(UC_ARM_REG_R0)

    def hook(self, u, pc, size, ctx):
        name = self.calls[pc]
        a, b, c, d = (u.reg_read(UC_ARM_REG_R0 + i) for i in range(4))
        e, f = struct.unpack("<II", u.mem_read(u.reg_read(UC_ARM_REG_SP), 8))
        ret = 1
        if name == "CreateFileMappingW":
            assert (a, b, c, d, e) == (0xFFFFFFFF, 0, 4, 0, SIZE_46) and self.text(f) == NAME_46
            ret = 73
            self.active.add(ret)
        elif name == "MapViewOfFile":
            assert (a, b, c, d, e) == (73, 2, 0, 0, SIZE_46)
            ret = MAPPING
            self.active.add(ret)
        elif name in ("UnmapViewOfFile", "CloseHandle"):
            self.active.remove(a)
        elif name == "info":
            ret = SCRATCH + 256
        elif name == "lookup":
            u.mem_write(SCRATCH + 768, tl.words(28) + self.interfaces[b, c] + b"\xff" * 19)
            ret = SCRATCH + 768
        elif name == "InterlockedCompareExchange":
            from driver.iphone.mock20 import exchange

            if a == MAPPING + 1408 and b == 4 and c == 1:
                pass
            ret = exchange(u, a, b, c)
        else:
            tail = (
                struct.unpack("<III", u.mem_read(u.reg_read(UC_ARM_REG_SP) + 8, 12))
                if name in ("desc", "getmode", "bulk", "intr")
                else (0, 0, 0)
            )
            ret = self.io.run(u, name, (a, b, c, d, e, f, *tail))
        u.reg_write(UC_ARM_REG_R0, ret)

    def _setup_config(self, cfg_num, pre_blob):
        self.current = cfg_num
        if cfg_num in (5, 6):
            self.io = MockPairDriver(self, "io_post_pair", self.case, self.pre_blob, self.server)
            self.io.attempted = 1
        config = self.io.data[cfg_num - 1] if cfg_num in (5, 6) else rawdata()[cfg_num - 1]
        self.interfaces = {}
        off = 9
        while off < len(config):
            row = config[off : off + config[off]]
            if row[1] == 4:
                self.interfaces[row[2], row[3]] = row
            off += len(row)
        dev = bytearray(tl.words(32) + bytes(18) + bytes(2) + tl.words(0, SCRATCH + 512))
        dev[4:6] = b"\x12\x01"
        dev[12:16] = b"\xac\x05\xa8\x12"
        dev[21] = len(self.io.data)
        self.cpu.mem_write(SCRATCH + 256, bytes(dev))
        self.cpu.mem_write(SCRATCH + 512, tl.words(32) + config[:9] + b"\xff" * 19)
        if cfg_num == 3:
            blob = bytearray(SIZE_46)
            blob[0:4] = tl.words(OPEN_46)
            if NEXT617:
                mode = 0 if self.case == "ncm617_no_mode" else MODE617
                struct.pack_into("<I", blob, DIAG617_OFF, mode)
            blob[PRE_OFF : PRE_OFF + PRE_SIZE] = pre_blob
            self.cpu.mem_write(MAPPING, bytes(blob) + b"end!")

    def run_flow(self, pre_blob):
        result = SCRATCH + 1024
        self._setup_config(3, pre_blob)
        self.write(result, 1)
        assert self.call(self.attach, 1234, SCRATCH, 0, 0, result, 0, 0) == 1
        # Simulate user-mode helper completing prefStage == 2 -> Mode 4 transition -> Config 5!
        # Wait: prepare21 runs inside Config 3 attach before Mode 4 SET_MODE, so Sleep(10) already sets prefStage=2!
        self._setup_config(6 if NEXT644 else 5, pre_blob)
        self.write(result, 1)
        rc = self.call(self.attach, 1234, SCRATCH, 0, 0, result, 0, 0)
        assert not self.active and self.io.allocated_work is None
        assert bytes(self.cpu.mem_read(MAPPING + SIZE_46, 4)) == b"end!"
        out = bytes(self.cpu.mem_read(MAPPING, SIZE_46))
        assert not any(out[PRE_OFF : PRE_OFF + PRE_SIZE]), "Session20.pairPre not wiped by DLL!"
        pair_stat = struct.unpack_from("<29I", out, 2008)
        return rc, out, pair_stat


def check_initial_modes(base):
    # Replay both local profiles and make sure close variants are not accepted.
    old, new = bytes((4, 4, 3, 4)), bytes((3, 3, 3, 0))
    checks = [(old, False, True), (new, False, INIT)]
    for value in (old, new):
        checks.append((value, True, False))
        for i in range(4):
            changed = bytearray(value)
            changed[i] ^= 1
            checks.append((bytes(changed), False, False))
    pre = bytes(PRE_SIZE)
    for mode, changed_config, expected in checks:
        r = DllRunner(base, "ok", pre)
        r.io.mode_reply = mode
        if changed_config:
            r.io.data[0].extend((2, 0x24))
            r.io.data[0][2] += 2
        r._setup_config(3, pre)
        result = SCRATCH + 1024
        r.write(result, 1)
        assert r.call(r.attach, 1234, SCRATCH, 0, 0, result, 0, 0) == 1
        out = bytes(r.cpu.mem_read(MAPPING, SIZE_46))
        assert struct.unpack_from("<4I", out, 420) == tuple(mode)
        assert struct.unpack_from("<I", out, 1128)[0] == r.io.attempts == int(expected)
        assert struct.unpack_from("<I", out, 1408)[0] == 2 * int(expected)
        assert not r.active and not r.io.owned and not r.io.live
        assert not r.server.setup_seen
    print("Initial profile checks passed", hex(base), len(checks), flush=True)


def check_post_modes(base, pre_blob):
    cases = [
        ((3, 3, 3, 0), (6, 3, 3, 0), bool(POST)),
        ((4, 4, 3, 4), (6, 4, 3, 4), True),
        ((3, 3, 3, 0), (3, 3, 3, 0), False),
        ((3, 3, 3, 0), (4, 4, 3, 4), False),
    ]
    for base_post in ((6, 4, 3, 4), (6, 3, 3, 0)):
        for i in range(4):
            changed = bytearray(base_post)
            changed[i] ^= 1
            cases.append(((4, 4, 3, 4), tuple(changed), False))
    for init_mode, post_mode, expect_enter in cases:
        r = DllRunner(base, "ok", pre_blob)
        r.io.mode_reply = bytes(init_mode)
        r._setup_config(3, pre_blob)
        result = SCRATCH + 1024
        r.write(result, 1)
        assert r.call(r.attach, 1234, SCRATCH, 0, 0, result, 0, 0) == 1
        r._setup_config(5, pre_blob)
        r.io.mode_reply = bytes(post_mode)
        r.write(result, 1)
        assert r.call(r.attach, 1234, SCRATCH, 0, 0, result, 0, 0) == 1
        assert not r.active and r.io.allocated_work is None
        assert not r.io.handles and not r.io.pipe and not r.io.owned and not r.io.live
        out = bytes(r.cpu.mem_read(MAPPING, SIZE_46))
        assert not any(out[PRE_OFF : PRE_OFF + PRE_SIZE]), "Session20.pairPre not wiped!"
        assert struct.unpack_from("<4I", out, 984) == post_mode
        rx3_res, rx3_stage = struct.unpack_from("<2I", out, 1772)
        stat = struct.unpack_from("<29I", out, 2008)
        ident = struct.unpack_from("<13I", out, ID_OFF)
        if expect_enter:
            assert (rx3_res, rx3_stage, stat[0], ident[0]) == (1, 5 if KIT else 4, 1, 0 if V158 else 1), (init_mode, post_mode, rx3_res, rx3_stage, stat[0], ident[0])
            if V158:
                assert struct.unpack_from("<2I",out,CM_OFF)==(1,1)
                assert not any(out[ID_OFF:]) and not r.server.service.id_writes
            assert stat[23] == 1 and r.server.query_seen and r.server.stop_seen
        else:
            assert (rx3_res, rx3_stage, stat[0], ident[0]) == (0, 0, 0, 0), (init_mode, post_mode, rx3_res, rx3_stage, stat[0], ident[0])
            assert not r.server.setup_seen
    print("Post-switch mode checks passed", hex(base), len(cases), flush=True)


class PairHelperModel(tl.LiveModel):
    temp = "\\Temp\\" + HELPER_46 + ".EXE"

    def __init__(self, scenario, child, rng_fn):
        self.temp = "\\Temp\\" + HELPER_IMAGE.name
        self.sd_card = SD_STAGE is not None
        if self.sd_card:
            self.test_image_path = HELPER_IMAGE if child else LAUNCH_IMAGE
            self.test_helper_path = HELPER_IMAGE
            self.test_media_root = USB_DIR
        super().__init__(scenario, child)
        if self.sd_card:
            assert self.marker == (SD_STAGE/"CEProbe"/"CP10.ID").read_bytes()
            assert "SDMemory_Class" in self.hw["active"]["41"]["Key"]
            if scenario != "sd_usb_busy":
                self.reg.remove("56")
        self.gate_size = 20
        self.extra = (
            "RegQueryInfoKeyW RegCreateKeyExW RegSetValueExW RegDeleteKeyW RegDeleteValueW "
            "InterlockedCompareExchange CryptAcquireContextW CryptReleaseContext CryptGenRandom "
            "WSAStartup WSACleanup socket closesocket WSAGetLastError"
        ).split()
        if not child:
            self.legacy = {}
            for name in ["CPUSB10"] + [f"IPRUN{j}" for j in range(12, 35)] + [
                "IPRUN38",
                "IPRUN39",
                "IPRUN40",
                "IPRUN44",
                *(["IPRUN46"] if KIT else []),
                *(["IPRUN47"] if KTLS else []),
                *(["IPRUN48"] if ISYN else []),
                *(["IPRUN49"] if CSM else []),
                *(["IPRUN50"] if IDENT else []),
                *(["IPRUN51"] if DESC else []),
                *(["IPRUN52"] if INIT else []),
                *(["IPRUN53"] if POST else []),
                *(["IPRUN54"] if MFI or CAPS else []),
                *(["IPRUN55"] if V1AUTH else []),
                *(["IPRUN56"] if V1AUTH or POWER else []),
                *(["IPRUN57"] if V1AUTH else []),
                *(["IPRUN57"] if V158 else []),
                *(["IPRUN58"] if V1AUTH else []),
                *(["IPRUN59"] if NEXT60 else []),
                *(["IPRUN60"] if NEXT61 else []),
                *(["IPRUN61"] if NEXT62 else []),
                *(["IPRUN62"] if NEXT63 else []),
                *(["IPRUN63"] if NEXT64 else []),
                *(["IPRUN64"] if NEXT65 else []),
                *(["IPRUN65"] if NEXT66 else []),
                *(["IPRUN66"] if NEXT67 else []),
                *(["IPRUN67"] if NEXT68 else []),
                *(["IPRUN68"] if NEXT69 else []),
                *(["IPRUN69"] if NEXT610 else []),
                *(["IPRUN610"] if NEXT611 else []),
                *(["IPRUN611"] if NEXT612 else []),
                *(["IPRUN612"] if NEXT613 else []),
                *(["IPRUN613"] if NEXT614 else []),
                *(["IPRUN614"] if NEXT615 else []),
                *(["IPRUN615"] if NEXT616 else []),
                *(["IPRUN616"] if NEXT617 else []),
                *(["IPRUN617"] if NEXT618 else []),
                *(["IPRUN618"] if NEXT619 else []),
                *(["IPRUN619"] if NEXT620 else []),
                *(["IPRUN620"] if NEXT621 else []),
                *(["IPRUN621"] if NEXT622 else []),
                *(["IPRUN622"] if NEXT623 else []),
                *(["IPRUN623"] if NEXT624 else []),
                *(["IPRUN624"] if NEXT625 else []),
                *(["IPRUN625"] if NEXT626 else []),
                *(["IPRUN626"] if NEXT627 else []),
                *(["IPRUN627"] if NEXT628 else []),
                *(["IPRUN628"] if NEXT629 else []), *(["IPRUN636"] if NEXT637 else []),
            ]:
                self.legacy[rf"\Temp\{name}.EXE"] = (ROOT / f".build/{name}.EXE").read_bytes()
            if scenario.startswith("old_"):
                self.files.update(self.legacy)
                if scenario in ("old_mixed", "old_mixstart"):
                    self.files[r"\Temp\IPRUN13.EXE"] += b"x"
                    self.files[r"\Temp\IPRUN14.EXE"] = b"other"
                self.files[r"\Temp\other.exe"] = b"unrelated"
        self.rng_fn = rng_fn
        self.crypto_handles = set()
        self.captured_pre = None
        self.auth_present = scenario != "auth_missing"
        self.auth_files = {55: MFI_PK8, 56: MFI_P7B} if MFI else {}
        self.auth_pos = {}
        self.auth_open = set()

    def tap(self, x, y):
        if NEXT617 and y == 320 and any(
            op[0] == "text" and op[3] == ("保留 SD 卡，USB 口留空" if self.sd_card else "现在可拔 U 盘") for op in self.ops
        ):
            if NEXT620 and not NEXT621:
                assert {"A   来源 2", "B   来源 4"} <= {op[3] for op in self.ops if op[0] == "text"}
            elif NEXT619:
                assert any(op[0] == "text" and op[3] == ("USB 已空，开始准备" if self.sd_card else "已拔盘，启用临时匹配") for op in self.ops)
            elif NEXT618:
                labels = {op[3] for op in self.ops if op[0] == "text"}
                assert {"A   声明 3", "B   声明 5"} <= labels
            x = 220 if MODE617 == 1 else 580
        super().tap(x, y)

    def bind(self, cpu):
        super().bind(cpu)
        cpu.mem_map(tl.SNAP + 4096, 4096)
        if MFI:
            cpu.mem_map(tl.SNAP + 8192, 8192)
        if NEXT668:
            cpu.mem_map(tl.SNAP + 16384, 4096)
        if self.child and self.scenario != "standalone":
            cpu.mem_write(tl.GATE, tl.words(0x43503678 if NEXT668 else 0x43503677 if NEXT667 else 0x43503676 if NEXT666 else 0x43503675 if NEXT665 else 0x43503674 if NEXT664 else 0x43503673 if NEXT663 else 0x43503672 if NEXT662 else 0x43503671 if NEXT661 else 0x43503670 if NEXT660 else 0x4350366f if NEXT659 else 0x4350366e if NEXT658 else 0x4350366d if NEXT657 else 0x4350366c if NEXT656 else 0x4350366b if NEXT655 else 0x4350366a if NEXT654 else 0x43503669 if NEXT653 else 0x43503668 if NEXT652 else 0x43503667 if NEXT651 else 0x43503666 if NEXT650 else 0x43503665 if NEXT649 else 0x43503664 if NEXT648 else 0x43503663 if NEXT647 else 0x43503662 if NEXT646 else 0x43503661 if NEXT645 else 0x43503660 if NEXT644 else 0x4350365F if NEXT643 else 0x4350365E if NEXT642 else 0x4350365D if NEXT641 else 0x4350365C if NEXT640 else 0x43503658 if NEXT637 else 0x43503654 if NEXT629 else 0x43503653 if NEXT628 else 0x43503652 if NEXT627 else 0x43503651 if NEXT626 else 0x43503650 if NEXT625 else 0x4350364F if NEXT624 else 0x4350364E if NEXT623 else 0x4350364D if NEXT622 else 0x4350364C if NEXT621 else 0x4350364B if NEXT620 else 0x4350364A if NEXT619 else 0x43503649 if NEXT618 else 0x43503648 if NEXT617 else 0x43503647 if NEXT616 else 0x43503646 if NEXT615 else 0x43503645 if NEXT614 else 0x43503644 if NEXT613 else 0x43503643 if NEXT612 else 0x43503642 if NEXT611 else 0x43503641 if NEXT610 else 0x43503639 if NEXT69 else 0x43503638 if NEXT68 else 0x43503637 if NEXT67 else 0x43503636 if NEXT66 else 0x43503635 if NEXT65 else 0x43503634 if NEXT64 else 0x43503633 if NEXT63 else 0x43503632 if NEXT62 else 0x43503631 if NEXT61 else 0x43503630 if NEXT60 else 0x43503539 if V1AUTH else 0x43503538 if V158 else 0x43503537 if POWER else 0x43503536 if CAPS else 0x43503535 if MFI else 0x43503534 if POST else 0x43503533 if INIT else 0x43503532 if DESC else 0x43503531 if IDENT else 0x43503530 if CSM else 0x43503439 if ISYN else 0x43503438 if KTLS else 0x43503437 if KIT else 0x43503436))

    def intercepts(self, call):
        if call in ("CryptAcquireContextW", "CryptGenRandom", "CryptReleaseContext"):
            return True
        return super().intercepts(call)

    def run(self, call, u, args, readstr, uint):
        a, b, c, d, e, f, g = args
        if CAPS and call == "CreateFileW":
            path = readstr(a).lower()
            assert all(t not in path for t in ("offline-mfi", "mfi-identity", ".pk8", ".p7b"))
        if MFI and call == "CreateFileW":
            path = readstr(a).lower()
            wanted = {"mfi-identity\\identity.pk8": 55, "mfi-identity\\certificate.p7b": 56}
            for suffix, handle in wanted.items():
                if path.endswith(suffix):
                    if self.sd_card:
                        assert path == USB_DIR.lower()+suffix
                    assert (b, c, e, f) == (0x80000000, 1, 3, 0x80)
                    if not self.auth_present:
                        self.err = 2
                        return 0xFFFFFFFF
                    self.auth_open.add(handle)
                    self.auth_pos[handle] = 0
                    return handle
        if MFI and call == "ReadFile" and a in self.auth_open:
            data = self.auth_files[a]
            pos = self.auth_pos[a]
            take = min(c, len(data) - pos)
            if take:
                u.mem_write(b, data[pos:pos + take])
            self.auth_pos[a] = pos + take
            uint(d, take)
            return 1
        if MFI and call == "CloseHandle" and a in self.auth_open:
            self.auth_open.remove(a)
            return 1
        if call == "CryptAcquireContextW":
            assert b == 0 and c == 0 and d == 24 and e == 0xF0000000
            if self.scenario == "prov_fail":
                self.err = 0x80090016
                return 0
            self.crypto_handles.add(777)
            uint(a, 777)
            return 1
        if call == "CryptGenRandom":
            assert a == 777 and a in self.crypto_handles
            if self.scenario == "rng_equal":
                u.mem_write(c, b"\x55" * b)
            elif self.scenario == "rng_fail":
                self.err = 87
                return 0
            else:
                u.mem_write(c, self.rng_fn(b))
            return 1
        if call == "CryptReleaseContext":
            assert a == 777 and a in self.crypto_handles
            self.crypto_handles.remove(a)
            return 1
        if call == "SetTimer" and b == 2 and c == 20:
            self.timer = True
            return b
        if call == "MessageBoxW":
            txt = readstr(b)
            self.messages.append(txt)
            if d == 0x40104:
                assert "信任此电脑" in txt and "QueryType" in txt
                return 7 if self.scenario == "old_nochange" else 6
            if d == 0x40203:
                return (
                    7
                    if self.scenario in ("cleanup", "old_all", "old_mixed")
                    else 2
                    if self.scenario in ("decline", "old_cancel")
                    else 6
                )
            return 1
        return super().run(call, u, args, readstr, uint)


def run_v1auth_all():
    print("1. Checking PE images...")
    check_pe()
    print(f"2. Running v1auth keygen and early identity load inside {HELPER_46}.EXE...")
    pre_by_base = {}
    for base_addr, tag in ((0x10000, 17), (0x50000, 42)):
        class KeygenCapture(PairHelperModel):
            def run(self, call, u, args, readstr, uint):
                res = super().run(call, u, args, readstr, uint)
                if (
                    call == "RegSetValueExW"
                    and readstr(args[1]) == OWNER_46
                    and self.captured_pre is None
                ):
                    snap_mem = bytes(u.mem_read(tl.SNAP, SIZE_46))
                    self.captured_pre = snap_mem[PRE_OFF : PRE_OFF + PRE_SIZE]
                return res

            def schedule(self):
                visible = [o[3] for o in self.ops if o[0] == "text"]
                if any("正在生成根密钥" in s or "正在生成主机密钥" in s for s in visible):
                    self.tick += 20
                    self.events.append((0x113, 2, 0))
                    return
                if "现在接入已解锁的 iPhone" in visible:
                    self.tap(360, 430)
                    return
                super().schedule()

        cap_w = KeygenCapture("normal", True, deterministic_rng(tag))
        _, reports, names = execute(HELPER_46, "normal", base=base_addr, window=cap_w)
        assert cap_w.captured_pre is not None and not cap_w.crypto_handles
        assert names == [USB_DIR + tl.REPORT + "01.TXT"], names
        assert struct.unpack_from("<3I", cap_w.captured_pre, 3152) == (1, 0, len(MFI_CERT_DER)), \
            struct.unpack_from("<3I", cap_w.captured_pre, 3152)
        assert len(reports) == 1 and assess(reports[0]) == "NO_SECOND_CALLBACK"
        pre_by_base[base_addr] = (cap_w.captured_pre, verify_arm_pre_certs(cap_w.captured_pre))
    assert pre_by_base[0x10000][1]["host_id"] != pre_by_base[0x50000][1]["host_id"]

    print(f"3. Testing {DRIVER_PATH.name} v1 authentication at both bases...")
    pre_blob, pre_info = pre_by_base[0x10000]
    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_x = x509.load_der_x509_certificate(pre_info["root_der"])
    wrong_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(x509.Name([]))
        .public_key(wrong_key.public_key())
        .serial_number(99)
        .not_valid_before(root_x.not_valid_before_utc)
        .not_valid_after(root_x.not_valid_after_utc)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(pre_info["root_priv"], hashes.SHA256())
    )
    expects = {
        "auth_ok": (1, len(MFI_CERT_DER), 32, 64, 2, 0),
        "auth_reject": (2, len(MFI_CERT_DER), 0, 0, 1, 0),
        "auth_timeout": (4, 0, 0, 0, 0, 3),
        "auth_cert_only": (3, len(MFI_CERT_DER), 0, 0, 1, 3),
        "auth_bad_challenge": (5, len(MFI_CERT_DER), 20, 0, 1, 0),
    }
    for dll_base in (0x10000000, 0x32000000):
        for case, expect in expects.items():
            r = DllRunner(dll_base, case, pre_blob, wrong_cert_pair=(wrong_cert, wrong_key))
            rc, out, stat = r.run_flow(pre_blob)
            assert rc == 1
            assert stat[0] == 1, (case, dll_base, stat)
            auth = struct.unpack_from("<8I", out, 2124)
            assert auth[:6] == expect, (case, dll_base, auth, expect)
            assert stat[23] == 1, (case, dll_base)
    print("V1AUTH driver checks passed", flush=True)
    if "--driver-only" not in sys.argv:
        run_end_to_end()


def check_mdns622(blocks):
    """Decode uncompressed DNS-SD records emitted by the simulated 6.21 ARM driver."""
    count = 0
    for block in blocks:
        at, size = struct.unpack_from("<HH", block, 20)
        frame = block[at:at+size]
        if frame[20] != 17:
            continue
        src, dst, udp = frame[22:38], frame[38:54], frame[54:]
        assert src == NCM65_LOCAL_IP and dst == bytes.fromhex("ff0200000000000000000000000000fb")
        assert struct.unpack_from(">HHH", udp) == (5353, 5353, len(udp))
        assert ncm65_checksum(src, dst, 17, udp) == 0
        dns = udp[8:]
        assert struct.unpack_from(">6H", dns) == (0, 0x8400, 0, 9, 0, 0)

        def name(pos):
            parts = []
            while dns[pos]:
                length = dns[pos]
                assert length <= 63
                pos += 1
                parts.append(dns[pos:pos+length].decode("ascii"))
                pos += length
            return ".".join(parts), pos + 1

        pos, records = 12, {}
        for _ in range(9):
            owner, pos = name(pos)
            kind, cls, ttl, length = struct.unpack_from(">HHIH", dns, pos)
            pos += 10
            end = pos + length
            assert end <= len(dns) and cls & 0x7fff == 1 and ttl > 0
            value = dns[pos:end]
            if kind in (12, 33):
                target, stop = name(pos + (6 if kind == 33 else 0))
                assert stop == end
                value = target if kind == 12 else (target, struct.unpack_from(">H", value, 4)[0])
            records.setdefault((owner, kind), []).append(value)
            pos = end
        assert pos == len(dns)
        for service in ("_airplay._tcp.local", "_raop._tcp.local"):
            assert service in records["_services._dns-sd._udp.local", 12]
            instance, = records[service, 12]
            assert instance.endswith("." + service) and records[instance, 16][0]
            assert records[instance, 33] == [("ceprobe.local", 7000)]
        assert records["ceprobe.local", 28] == [src]
        count += 1
    assert count == 3, count
    print("6.22: 3 ARM announcements verified: AirPlay + RAOP, ceprobe.local, local IPv6, TCP 7000")


def check_ncm617(io, out, case):
    diag = struct.unpack_from("<16I", out, DIAG617_OFF)
    mode, uif, ctrl, iface, mac, match, to_in, to_out, sent, first_out, first_in, restored, tries_in, tries_out, stage, mac_ctrl = diag
    assert not io.pending and not io.ncm_pipes and not io.handles and not io.pipe
    assert io.alt == {3: 0, 5: 0} and not io.allocated and io.ncm_buf is None
    assert mode == (0 if case == "ncm617_no_mode" else MODE617), diag
    if case in ("post_other", "post_reject"):
        assert uif == (NCM_UIF if NEXT618 and case == "post_reject" else 0)
        assert not any(diag[2:]) and not io.ncm_alt_steps
        return

    ncm = struct.unpack_from("<8I", out, 2356 + SHIFT625)
    start = struct.unpack_from("<I", out, 2304 + SHIFT625)[0]
    if NEXT618 and not mode:
        assert not any(diag) and not any(ncm) and not start and not io.ncm_alt_steps
        assert struct.unpack_from("<I", out, 2156)[0] == 4  # no identification sent
        return
    if not mode:
        assert stage == 1 and ctrl == iface == start == ncm[0] == 0 and ncm[7] == 14, (diag, ncm)
        assert not io.ncm_alt_steps
        return
    if NEXT620 and case in ("mac_same", "mac_invalid", "mac_io"):
        expected = {"mac_same": (4, 4, 1), "mac_invalid": (4, 3, 0), "mac_io": (2, 4, 0)}
        assert struct.unpack_from("<3I", out, DIAG617_OFF + 64) == expected[case]
        assert not any((mac_ctrl, mac, start, tries_in, tries_out, restored, ncm[0]))
        assert stage == 1 and ncm[7] == 15 and not io.ncm_alt_steps
        return
    assert (uif, ctrl, iface, mac_ctrl) == (NCM_UIF, NCM_DATA_IF-1, NCM_DATA_IF, MAC_SOURCE), diag
    use_default = not NEXT620 and case in ("post_proactive", "post_push")
    assert (mac, match) == (int(not use_default), int(use_default)), (case, diag)
    if NEXT619:
        values = struct.unpack_from("<3I", out, DIAG617_OFF + 64)
        expected = {"post_proactive": (0, 0, 0), "post_push": (3, 4, 0),
                    "ncm617_timeout": (4, 4, 1)}.get(case, (4, 4, 2))
        if NEXT620:
            expected = (4, 4, 2)
        assert values == expected, (case, values, expected)
    if NEXT629:
        assert restored == 0, (restored, diag, ncm, io.ncm_alt_steps, io.ncm_pipes, io.alt)
        assert io.ncm_alt_steps == [], io.ncm_alt_steps
        assert io.ncm_borrow_reads == io.ncm_in_attempts, (io.ncm_borrow_reads, io.ncm_in_attempts)
        assert ("setAlt", 3, 1) in io.actions and ("setAlt", 3, 0) in io.actions, io.actions
    elif NEXT628:
        assert restored == 1, (restored, diag, ncm, io.ncm_alt_steps, io.ncm_pipes, io.alt)
        assert io.ncm_alt_steps in (
            [("getAlt", 0), ("setAlt", 1), ("getAlt", 1), ("setAlt", 0), ("getAlt", 0)],
            [("getAlt", 1), ("setAlt", 0), ("getAlt", 0)]), io.ncm_alt_steps
    else:
        assert restored == int(NCM_DATA_IF == 5), (restored, diag, ncm, io.ncm_alt_steps, io.ncm_pipes, io.alt)
        assert io.ncm_alt_steps == ([
            ("getAlt", 0), ("setAlt", 1), ("getAlt", 1), ("setAlt", 0), ("getAlt", 0),
        ] if NCM_DATA_IF == 5 else []), io.ncm_alt_steps
    assert tries_in == io.ncm_in_attempts and tries_out == io.ncm_out_attempts
    assert sent == len(io.ncm_out)
    if case == "ncm617_open_fail":
        assert stage == 4 and start == ncm[0] == tries_in == tries_out == 0 and ncm[7] == 12, (diag, ncm)
        return
    if NEXT621:
        stats = struct.unpack_from("<8I", out, DIAG617_OFF+76)
        if case in ("reply621", "mux627") if NEXT627 else case == "reply621":
            import os
            if NEXT628:
                assert stats[:4] == (2, 2, 8, 8) and stats[6:] == (4, 4), stats
                assert 0 < stats[4] < 1000 and 0 < stats[5] <= ncm[6], stats
                obs = struct.unpack_from("<8I",out,DIAG617_OFF+108)
                assert obs == (0,0,0,0,0,0,0,0), obs
                rr = struct.unpack_from("<10I",out,DIAG617_OFF+140)
                assert rr == (0,0,0,0,0,0,0,0,0,0), rr
                rn = struct.unpack_from("<24I",out,DIAG617_OFF+180)
                assert not any(rn), rn
                lens = struct.unpack_from("<8I",out,DIAG617_OFF+276)
                hashes = struct.unpack_from("<8I",out,DIAG617_OFF+308)
                assert not any(lens) and not any(hashes)
                miss = struct.unpack_from("<I",out,DIAG617_OFF+468)[0]
                assert miss == 0
            elif NEXT622 or os.environ.get("CEPROBE_CHECK622") == "1":
                check_mdns622(io.ncm_out)
                assert stats[:4] == (2, 2, 8, 8) and stats[6:] == (4, 4), stats
                assert 0 < stats[4] < 1000 and 0 < stats[5] <= ncm[6], stats
            if NEXT623 and not NEXT628:
                obs = struct.unpack_from("<8I",out,DIAG617_OFF+108)
                if NEXT626:
                    assert obs == (1,1,1,6,1,1,1,1), obs
                else:
                    assert obs == (1,1,1,4,1,1,1,1), obs
                if NEXT624:
                    rr = struct.unpack_from("<10I",out,DIAG617_OFF+140)
                    if NEXT626:
                        assert rr == (0,1,9,2,2,0,2,2,0,0), rr
                        rn = struct.unpack_from("<24I",out,DIAG617_OFF+180)
                        assert rn == (2,2,1,1,0,1, 0,1,0,0,0,1, 1,1,0,0,0,0, 0,0,0,0,0,0), rn
                        lens = struct.unpack_from("<8I",out,DIAG617_OFF+276)
                        hashes = struct.unpack_from("<8I",out,DIAG617_OFF+308)
                        ptr = struct.unpack_from("<8I",out,DIAG617_OFF+340)
                        ptz = struct.unpack_from("<8I",out,DIAG617_OFF+372)
                        srv = struct.unpack_from("<8I",out,DIAG617_OFF+404)
                        srvz = struct.unpack_from("<8I",out,DIAG617_OFF+436)
                        miss = struct.unpack_from("<I",out,DIAG617_OFF+468)[0]
                        h = 2166136261
                        for ch in b"a._hap._tcp.local":
                            h = ((h ^ ch) * 16777619) & 0xffffffff
                        assert lens == (17,0,0,0,0,0,0,0), lens
                        assert hashes[0] == h and not any(hashes[1:]), (hashes, h)
                        assert ptr == (1,0,0,0,0,0,0,0) and ptz == (1,0,0,0,0,0,0,0), (ptr, ptz)
                        assert not any(srv) and not any(srvz) and miss == 0, (srv, srvz, miss)
                    else:
                        assert rr == (0,1,7,2,2,0,1,1,0,0), rr
            peer = struct.unpack_from("<4I", out, 2468 + SHIFT625)
            assert peer == (1, 2, 2, 2), (peer, stats, ncm)
            if NEXT627:
                f627 = struct.unpack_from("<12I", out, DIAG617_OFF + 472)
                (ready, first_start, start_count, first_ns, first_peer_na,
                 syn_any, first_syn, first_syn_port, first_data, first_info,
                 mux_count, mux_overflow) = f627
                retry = struct.unpack_from("<I", out, 2484 + SHIFT625)[0]
                n628 = struct.unpack_from("<8I", out, DIAG617_OFF + 648)
                again, local, ipv4, arp, rs, ra, mld, dhcp6 = n628
                if NEXT628:
                    assert 0 < first_start <= ncm[6] and 0 < ready <= ncm[6], f627
                    assert start_count == 1 and retry == 0 and again == 0, (start_count, retry, n628)
                    assert 0 < first_peer_na <= ncm[6], f627
                    assert syn_any == 2 == ncm[5] + 1 and first_syn_port == 7000 and local == 2, (f627, n628)
                    assert 0 < first_syn <= first_data <= first_info <= ncm[6], f627
                    assert (ipv4, arp, rs, ra, mld, dhcp6) == (0,) * 6, n628
                    if case == "mux627":
                        assert mux_count == 1 and mux_overflow == 0, f627
                        mk = struct.unpack_from("<I", out, DIAG617_OFF + 520)[0]
                        ml = struct.unpack_from("<I", out, DIAG617_OFF + 584)[0]
                        assert (mk, ml) == (0x4155, 11), (mk, ml, f627)
                    else:
                        assert mux_count == 0 and mux_overflow == 0, f627
                else:
                    assert first_in <= ready <= first_start <= ncm[6], f627
                    assert start_count == 3 and retry == 2, (start_count, retry, f627)
                    assert first_ns == 0 and 0 < first_peer_na <= ncm[6], f627
                    assert syn_any == 1 == ncm[5] and first_syn_port == 7000, f627
                    assert 0 < first_syn <= first_data <= first_info <= ncm[6], f627
                    if case == "mux627":
                        assert mux_count == 1 and mux_overflow == 0, f627
                        mk = struct.unpack_from("<I", out, DIAG617_OFF + 520)[0]
                        ml = struct.unpack_from("<I", out, DIAG617_OFF + 584)[0]
                        assert (mk, ml) == (0x4155, 11), (mk, ml, f627)
                    else:
                        assert mux_count == 0 and mux_overflow == 0, f627
        elif case == "ncm617_timeout":
            assert not any(stats)
    if NEXT627 and case == "ncm617_timeout":
        if NEXT628:
            assert stage == 6 and start == 1 and ncm[0] == 1, (diag, ncm)
            assert ncm[1] == ncm[2] == sent == first_out == first_in == 0 and ncm[7] == 0, (diag, ncm)
            assert to_out == tries_out and to_out >= 3
            ready, first_start, start_count, first_ns, first_na, syn_any, first_syn, first_syn_port, first_data, first_info, mux_count, mux_overflow = struct.unpack_from("<12I", out, DIAG617_OFF + 472)
            assert ready == 0 and first_start > 0 and start_count == 1, (ready, first_start, start_count)
            assert (first_ns, first_na, syn_any, first_syn, first_syn_port, first_data, first_info, mux_count, mux_overflow) == (0,) * 9
            n628 = struct.unpack_from("<8I", out, DIAG617_OFF + 648)
            assert not any(n628), n628
            return
        assert stage == 6 and start == 0 and ncm[0] == 1, (diag, ncm)
        assert ncm[1] == ncm[2] == sent == first_out == first_in == 0 and ncm[7] == 6, (diag, ncm)
        assert to_out == tries_out and to_out >= 3
        fields627 = struct.unpack_from("<12I", out, DIAG617_OFF + 472)
        assert not any(fields627), fields627
        return
    if NEXT628 and case == "retry628":
        assert stage == 6 and start == ncm[0] == 1 and ncm[3:] == (0, 0, 0, ncm[6], 0), (diag, ncm)
        assert ncm[1] == ncm[2] == 0 and first_in == 0 and 0 < first_out <= ncm[6], (diag, ncm)
        assert to_out == 0 and sent == tries_out >= 1, (diag, ncm)
        f627 = struct.unpack_from("<12I", out, DIAG617_OFF + 472)
        ready, first_start, start_count, first_ns, first_na, syn_any, first_syn, first_syn_port, first_data, first_info, mux_count, mux_overflow = f627
        n628 = struct.unpack_from("<8I", out, DIAG617_OFF + 648)
        again, local, ipv4, arp, rs, ra, mld, dhcp6 = n628
        retry = struct.unpack_from("<I", out, 2484 + SHIFT625)[0]
        assert ready == first_out and 0 < first_start <= ready <= ncm[6], (f627, first_out)
        assert start_count == 2 and retry == 1 and 0 < again <= ncm[6], (f627, retry, n628)
        assert (first_ns, first_na, syn_any, first_syn, first_syn_port, first_data, first_info, mux_count, mux_overflow) == (0,) * 9
        assert (local, ipv4, arp, rs, ra, mld, dhcp6) == (0,) * 7, n628
        return
    assert stage == 6 and start == ncm[0] == 1
    assert to_in > 0 and tries_in == to_in + ncm[1]
    if case == "ncm617_timeout":
        assert ncm[1] == ncm[2] == sent == first_out == first_in == 0 and ncm[7] == 6, (diag, ncm)
        assert to_out == tries_out and to_out >= 3
    else:
        assert to_out == 0 and sent == tries_out > 0
        assert 0 < first_out <= first_in <= ncm[6], (diag, ncm)
    if NEXT627 and case not in ("reply621", "mux627", "ncm617_timeout", "retry628"):
        f627 = struct.unpack_from("<12I", out, DIAG617_OFF + 472)
        (ready, first_start, start_count, first_ns, first_peer_na,
         syn_any, first_syn, first_syn_port, first_data, first_info,
         mux_count, mux_overflow) = f627
        retry = struct.unpack_from("<I", out, 2484 + SHIFT625)[0]
        if NEXT628:
            n628 = struct.unpack_from("<8I", out, DIAG617_OFF + 648)
            again, local, ipv4, arp, rs, ra, mld, dhcp6 = n628
            assert 0 < first_start <= ncm[6] and 0 < ready <= ncm[6], (first_in, f627)
            assert start_count == 1 and retry == 0 and again == 0, (start_count, retry, n628)
            assert first_ns == 0 and first_peer_na == 0, f627
            assert syn_any == 2 == ncm[5] + 1 and first_syn_port == 7000 and local == 2, (f627, n628)
            assert 0 < first_syn <= first_data <= first_info <= ncm[6], f627
            assert (ipv4, arp, rs, ra, mld, dhcp6) == (0,) * 6, n628
            assert mux_count == 0 and mux_overflow == 0, f627
        else:
            assert first_in <= ready <= first_start <= ncm[6], (first_in, f627)
            assert start_count == 3 and retry == 2, (start_count, retry, f627)
            assert first_ns == 0 and first_peer_na == 0, f627
            assert syn_any == 1 == ncm[5] and first_syn_port == 7000, f627
            assert 0 < first_syn <= first_data <= first_info <= ncm[6], f627
            assert mux_count == 0 and mux_overflow == 0, f627


def run_next60_all():
    print("1. Checking PE images...")
    check_pe()
    print(f"2. Testing startup with synthetic fixtures in {HELPER_IMAGE.name}...")
    pre_by_base = {}
    for base_addr, tag in ((0x10000, 17), (0x50000, 42)):
        class KeygenCapture(PairHelperModel):
            def run(self, call, u, args, readstr, uint):
                res = super().run(call, u, args, readstr, uint)
                if (
                    call == "RegSetValueExW"
                    and readstr(args[1]) == OWNER_46
                    and self.captured_pre is None
                ):
                    snap_mem = bytes(u.mem_read(tl.SNAP, SIZE_46))
                    self.captured_pre = snap_mem[PRE_OFF : PRE_OFF + PRE_SIZE]
                return res

            def schedule(self):
                visible = [o[3] for o in self.ops if o[0] == "text"]
                if any("正在生成根密钥" in s or "正在生成主机密钥" in s for s in visible):
                    self.tick += 20
                    self.events.append((0x113, 2, 0))
                    return
                if "现在接入已解锁的 iPhone" in visible:
                    self.tap(360, 430)
                    return
                super().schedule()

        cap_w = KeygenCapture("normal", True, deterministic_rng(tag))
        _, reports, names = execute(HELPER_46, "normal", base=base_addr, window=cap_w)
        assert cap_w.captured_pre is not None and not cap_w.crypto_handles
        assert names == [USB_DIR + tl.REPORT + "01.TXT"], names
        assert struct.unpack_from("<3I", cap_w.captured_pre, 3152) == (1, 0, len(MFI_CERT_DER)), \
            struct.unpack_from("<3I", cap_w.captured_pre, 3152)
        assert len(reports) == 1 and assess(reports[0]) == "NO_SECOND_CALLBACK"
        pre_by_base[base_addr] = (cap_w.captured_pre, verify_arm_pre_certs(cap_w.captured_pre))
    assert pre_by_base[0x10000][1]["host_id"] != pre_by_base[0x50000][1]["host_id"]

    print(f"3. Testing {DRIVER_PATH.name} version {tl.VERSION} identification and rejection at both bases...")
    pre_blob, pre_info = pre_by_base[0x10000]
    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root_x = x509.load_der_x509_certificate(pre_info["root_der"])
    wrong_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(x509.Name([]))
        .public_key(wrong_key.public_key())
        .serial_number(99)
        .not_valid_before(root_x.not_valid_before_utc)
        .not_valid_after(root_x.not_valid_after_utc)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(pre_info["root_priv"], hashes.SHA256())
    )
    expects = {
        "post_start": (1, 1, 0x1D00, 6, 1, 0x1D02, 6, 0x4300, 36 if NEXT62 else 6),
        "post_proactive": (2, 0, 0, 0, 1, 0x1D02, 6, 0x4300, 36 if NEXT62 else 6),
        "post_reject": (2, 0, 0, 0, 2, 0x1D03, 10 if NEXT61 else 6, 0, 0),
        "post_other": (3, 0, 0x4300, 6, 0, 0, 0, 0, 0),
    }
    if NEXT63:
        expects["post_push"] = (1, 1, 0x1D00, 6, 1, 0x1D02, 6, 0x5001, 55)
        if NEXT625:
            expects["post_push16"] = (1, 1, 0x1D00, 6, 1, 0x1D02, 6, 0x5001, 55)
    push_cases = (("post_start", "post_proactive", "post_push", "post_push16")
                  if NEXT625 else ("post_start", "post_proactive", "post_push"))
    for dll_base in (0x10000000, 0x32000000):
        for case, expect in expects.items():
            r = DllRunner(dll_base, case, pre_blob, wrong_cert_pair=(wrong_cert, wrong_key))
            rc, out, stat = r.run_flow(pre_blob)
            assert rc == 1
            assert stat[0] == 1, (case, dll_base, stat)
            auth = struct.unpack_from("<8I", out, 2124)
            assert auth[:6] == (1, len(MFI_CERT_DER), 32, 64, 2, 0), (case, dll_base, auth)
            post = struct.unpack_from("<11I", out, 2156)
            assert post[:9] == expect, (case, dll_base, post, expect)
            assert post[10] == 0, (case, dll_base, post)
            if NEXT61 and case == "post_reject":
                reject = struct.unpack_from("<2I", out, 2200)
                assert reject == (64, 0), (case, dll_base, reject)
            if NEXT62:
                flow = struct.unpack_from("<5I", out, 2208)
                if case in push_cases:
                    assert flow == (1, 5, 0, 1, 16), (case, dll_base, flow)
                    assert r.server.service.post_writes == 6, (case, dll_base, r.server.service.post_writes)
                else:
                    assert flow[:3] == (0, 0, 0) and flow[3] in (0, 2), (case, dll_base, flow)
            if NEXT63:
                seq = struct.unpack_from("<I", out, 2228)[0]
                post_n = 16 if NEXT625 else 8
                kinds = struct.unpack_from(f"<{post_n}I", out, 2232)
                lens = struct.unpack_from(f"<{post_n}I", out, 2232 + 4 * post_n)
                last = struct.unpack_from("<2I", out, 2232 + 8 * post_n)
                if case in ("post_start", "post_proactive"):
                    assert (seq, kinds[0], lens[0], last) == (1, 0x4300, 36, (0x4300, 36)), (case, dll_base, seq, kinds, lens, last)
                elif case == "post_push":
                    if NEXT625:
                        assert (seq, kinds[:9], lens[:9], last) == (9,
                            (0x5001, 0xAE01, 0xAE01, 0xAE01, 0x5001, 0x5001, 0x4158, 0x4155, 0x4300),
                            (55, 12, 11, 11, 28, 33, 33, 11, 36), (0x4300, 36)), (case, dll_base, seq, kinds, lens, last)
                        assert not any(kinds[9:]) and not any(lens[9:]), (case, dll_base, kinds, lens)
                    else:
                        assert (seq, kinds[:2], lens[:2], last) == (2, (0x5001, 0x4300), (55, 36), (0x4300, 36)), (case, dll_base, seq, kinds, lens, last)
                elif case == "post_push16":
                    assert (seq, kinds[15], lens[15], last) == (16, 0x4300, 36, (0x4300, 36)), (case, dll_base, seq, kinds, lens, last)
                    assert all(kinds[i] == 0x5001 and lens[i] == 55 for i in range(15)), (case, dll_base, kinds, lens)
                else:
                    assert seq == 0, (case, dll_base, seq)
            if NEXT64:
                start = struct.unpack_from("<5I", out, 2304 + SHIFT625)
                if case in push_cases:
                    assert start == (1, 133 if NEXT647 else 149 if NEXT637 else 133 if NEXT615 else 129, start[2], 0, 0), (case, dll_base, start)
                    assert start[2] > 0, (case, dll_base, start)
                    expected_starts = 3 if NEXT614 or NEXT613 else 2 if NEXT612 else 1
                    if NEXT628:
                        expected_starts = 1
                    assert r.server.service.start_writes == expected_starts, (case, dll_base, r.server.service.start_writes)
                else:
                    assert start == (0, 0, 0, 0, 0), (case, dll_base, start)
                    assert r.server.service.start_writes == 0, (case, dll_base, r.server.service.start_writes)
            if NEXT637:
                lw = struct.unpack_from('<83I',out,LW637_OFF)
                peer = r.io.peer637
                assert not peer.pending and not r.io.ncm_pipes and not any(r.io.alt.values())
                if case in push_cases:
                    expected_blocks = 7 if NEXT660 else (8 if NEXT647 else 7) if NEXT64X else 6
                    assert lw[:10] == (1,1,1,len(DATA637),1,0,expected_blocks,0,5,0), (case,lw,peer.synacks,peer.fins)  # 6.39: +1 block for NA reply to NS probe; 6.41: separate pre-start NS and post-start SYN blocks
                    assert lw[10] >= 30000 and lw[11] == 1 and lw[14] >= 74, (case,lw)
                    assert lw[15] >= 0 and lw[16] >= 0, (case,lw)
                    assert peer.overlap and peer.aborts and peer.synacks == peer.fins == 1 and not peer.queue
                    # 6.38 OUT accounting: submitted and full-write once; no short/write error/cancel
                    assert lw[66] >= 1 and lw[67] >= 1 and lw[68] >= 1, (case, lw[66:69])
                    assert lw[69] == 0 and lw[70] == 0 and lw[71] == 0, (case, lw[69:72])
                    assert lw[77] >= 1, (case, lw[77:79])
                    if NEXT660:
                        # The synthetic peer answers only explicit NS. Expect the
                        # solicited NA to it, but no probe or incoming reply.
                        assert lw[78:83] == (0,1,1,0,0), (case,lw[77:83])
                    else:
                        assert lw[80] >= 1 and lw[81] >= 1 and lw[82] >= 1, (case, lw[80:83])
                    if NEXT640:
                        ti = timing640(out)
                        expected_flags = 0x5ffff | (0x20000 if case in ("post_start", "post_push", "post_push16") else 0)
                        if NEXT660:
                            expected_flags &= ~((1<<8)|(1<<10)|(1<<11))
                        assert ti["flags"] == expected_flags and ti["ready"] == 15, (case, ti)
                        if NEXT644:
                            assert ti["bootMs"] <= ti["readyMs"] <= ti["startAtMs"] <= ti["startDoneMs"], (case, ti)
                            assert ti["pumpMs"] <= ti["inMs"] <= ti["rxMs"] <= ti["synMs"], (case, ti)
                            assert lw[65] == 0, (case, lw[64:66])
                        elif NEXT64X:
                            assert ti["bootMs"] <= ti["readyMs"] <= ti["rxMs"], (case, ti)
                            assert ti["pumpMs"] <= ti["inMs"] <= ti["rxMs"] <= ti["startAtMs"] <= ti["startDoneMs"] <= ti["synMs"], (case, ti)
                            assert ti["startAtMs"] - ti["rxMs"] >= 490, (case, ti)
                        else:
                            assert ti["bootMs"] <= ti["startAtMs"] <= ti["startDoneMs"] <= ti["pumpMs"] <= ti["inMs"], (case, ti)
                        assert ti["inMs"] <= ti["rxMs"] <= ti["synMs"] <= ti["saMs"] <= ti["acceptedMs"] <= ti["dataMs"] <= ti["closedMs"], (case, ti)
                        if NEXT660:
                            assert ti["rxMs"] <= ti["frNsMs"] <= ti["synMs"], ti
                            assert ti["nsMs"] == ti["naSeenMs"] == ti["naMatchMs"] == 0, ti
                        else:
                            assert ti["rxMs"] <= ti["frNsMs"] <= ti["naMatchMs"] and ti["naSeenMs"] <= ti["naMatchMs"], (case, ti)
                        assert ti["outFullMs"] <= ti["saMs"] and ti["pumpCalls"] > 0 and ti["inSubmits"] > 0 and ti["maxGap"] > 0, (case, ti)
                        assert ti["poll"] == ti["pollMsg"] + ti["pollTimeout"] + ti["pollError"], ti
                        assert ti["pollStored"] == min(ti["pollMsg"], 4) and ti["pollMore"] == ti["pollMsg"] - ti["pollStored"], ti
                        assert (ti["ndState"] in (2, 3) if NEXT644 else ti["ndState"] == 2) and ti["ndSeen"] & (1 << 2), ti
                        assert ti["dstAny"] >= ti["dstTCP"] >= ti["dst7000"] >= 1, ti
                else:
                    assert not any(lw[:11]), (case,lw[:11])
            if NEXT65 and not NEXT637:
                ncm = struct.unpack_from("<8I", out, 2356 + SHIFT625)
                expected_blocks = 4 if NEXT617 else 2 if NEXT614 else 3 if NEXT613 else 5 if NEXT610 else 2 if NEXT69 else 5 if NEXT68 else 4 if NEXT67 else 3 if NEXT66 else 2
                if case in push_cases:
                    expected_ncm = (1, expected_blocks, expected_blocks, 0, 0, 1) if NEXT614 else (1, expected_blocks, expected_blocks, 1, 1, 1)
                    assert ncm[:6] == expected_ncm, (case, dll_base, ncm)
                    assert ncm[7] == 0, (case, dll_base, ncm)
                else:
                    assert all(v == 0 for v in ncm), (case, dll_base, ncm)
            if NEXT66 and not NEXT637:
                mdns = struct.unpack_from("<6I", out, 2388 + SHIFT625)
                expected_mdns = (0, 0, 0, 0, 2, 0) if NEXT628 or NEXT617 else (0, 0, 0, 0, 0, 0) if NEXT614 else (1, 1, 1, 0, 0, 0) if NEXT610 else (0, 0, 0, 0, 0, 0) if NEXT69 else (3, 3, 3, 0, 0, 0) if NEXT68 else (2, 2, 2, 0, 0, 0) if NEXT67 else (1, 1, 1, 0, 0, 0)
                if case in push_cases:
                    assert mdns == expected_mdns, (case, dll_base, mdns)
                else:
                    assert mdns == (0, 0, 0, 0, 0, 0), (case, dll_base, mdns)
            if NEXT67 and not NEXT637:
                mq = struct.unpack_from("<8I", out, 2412 + SHIFT625)
                expected_mq = (0, 0, 0, 0, 0, 0, 0, 0) if NEXT628 or NEXT614 else (0, 0, 0, 1, 0, 0, 0, 0) if NEXT610 else (0, 0, 0, 0, 0, 0, 0, 0) if NEXT69 else (0, 0, 0, 3, 0, 0, 0, 0) if NEXT68 else (1, 1, 0, 1, 1, 0, 0, 0)
                if case in push_cases:
                    assert mq == expected_mq, (case, dll_base, mq)
                else:
                    assert mq == (0, 0, 0, 0, 0, 0, 0, 0), (case, dll_base, mq)
            if NEXT68 and not NEXT637:
                ms = struct.unpack_from("<5I", out, 2444 + SHIFT625)
                expected_ms = (0, 0, 0, 0, 0) if NEXT628 or NEXT614 else (0, 0, 1, 0, 0) if NEXT610 else (0, 0, 0, 0, 0) if NEXT69 else (1, 1, 1, 0, 0)
                if case in push_cases:
                    assert ms == expected_ms, (case, dll_base, ms)
                else:
                    assert ms == (0, 0, 0, 0, 0), (case, dll_base, ms)
            if NEXT69 and not NEXT637:
                ann = struct.unpack_from("<I", out, 2464 + SHIFT625)[0]
                if case in push_cases:
                    assert ann == (0 if NEXT628 else 3), (case, dll_base, ann)
                else:
                    assert ann == 0, (case, dll_base, ann)
            if NEXT610 and not NEXT637:
                peer = struct.unpack_from("<4I", out, 2468 + SHIFT625)
                expected_peer = (1, 2, 0, 0) if NEXT614 or NEXT613 else (1, 2, 1, 1)
                if case in push_cases:
                    assert peer == expected_peer, (case, dll_base, peer)
                else:
                    assert peer == (0, 0, 0, 0), (case, dll_base, peer)
            if NEXT612 and not NEXT637:
                retry = struct.unpack_from("<I", out, 2484 + SHIFT625)[0]
                expected_retry = 2 if NEXT613 else 1
                expected_starts = 3 if NEXT613 else 2
                if NEXT614:
                    expected_retry = 2
                    expected_starts = 3
                if NEXT628:
                    expected_retry = 0
                    expected_starts = 1
                if case in push_cases:
                    assert retry == expected_retry, (case, dll_base, retry)
                    assert r.server.service.start_writes == expected_starts, (case, dll_base, r.server.service.start_writes)
                else:
                    assert retry == 0, (case, dll_base, retry)
                    assert r.server.service.start_writes == 0, (case, dll_base, r.server.service.start_writes)
            if NEXT614 and not NEXT637:
                tcp = struct.unpack_from("<4I", out, 2488 + SHIFT625)
                if case in push_cases:
                    assert tcp == (1, 1, 1, 1), (case, dll_base, tcp)
                else:
                    assert tcp == (0, 0, 0, 0), (case, dll_base, tcp)
            if NEXT617 and not NEXT637:
                check_ncm617(r.io, out, case)
            if NEXT616:
                nxt = struct.unpack_from("<3I", out, 2504 + SHIFT625)
                assert nxt == (0, 0, 0), (case, dll_base, nxt)
            assert stat[23] == 1, (case, dll_base)
        if NEXT637:
            for variant, error in (("idle",0),("bad",5),("open_fail",12)):
                r = DllRunner(dll_base,"post_start",pre_blob)
                r.network_case = variant
                rc,out,stat = r.run_flow(pre_blob)
                lw = struct.unpack_from("<83I",out,LW637_OFF)
                assert rc == stat[0] == stat[23] == 1
                assert not r.io.peer637.pending and not r.io.ncm_pipes and not any(r.io.alt.values())
                expected_retry = 2 if NEXT64X and variant == "idle" else 0
                assert lw[:10] == (1,0,0,0,0,0,0,expected_retry,5,error) and lw[11] == 1,(variant,lw)
                if NEXT64X:
                    assert r.server.service.start_writes == (3 if variant == "idle" else 1 if (NEXT644 and variant == "bad") else 0)
                else:
                    assert r.server.service.start_writes == int(variant != "open_fail")
                if variant == "idle":
                    if NEXT666:
                        check_sends666(out, [1,2,3])
                    assert lw[10] >= 30000 and r.io.peer637.aborts > 0
                    if NEXT64X:
                        assert lw[7] == 2 and r.server.service.start_writes == 3, (lw[7], r.server.service.start_writes)
                    if NEXT640:
                        ti = timing640(out)
                        assert ti["ready"] == 15 and ti["flags"] & (1 << 4) and ti["flags"] & (1 << 5), ti
                        assert not ti["flags"] & ((1 << 12) | (1 << 13) | (1 << 14) | (1 << 15)), ti
                        assert ti["poll"] == ti["pollMsg"] + ti["pollTimeout"] + ti["pollError"], ti
            r = DllRunner(dll_base,"post_start",pre_blob)
            r.network_case = "cold"
            rc,out,stat = r.run_flow(pre_blob)
            lw = struct.unpack_from("<83I",out,LW637_OFF)
            assert rc == stat[0] == stat[23] == 1, ("cold", stat[0])
            # SYN first, then peer answers lwIP's NS with a matching NA -> handshake
            if NEXT64X:
                # The accelerated virtual USB clock can spend most of the observation window
                # before the delayed NA frees the queued SYN-ACK. Assert reached stages;
                # test_net633 covers the complete cold-cache handshake with a stable clock.
                assert lw[:2] == (1,1) and lw[7:10] == (0,5,0), ("cold", lw[:10], timing640(out))
                if lw[4]:
                    assert lw[2] == 1 and lw[3] == len(DATA637) and lw[5] == 0, lw[:10]
                else:
                    assert lw[3] == 0 and lw[5] == int(bool(lw[2])), lw[:10]
                assert lw[77] >= 1, ("cold", lw[77:79])
                ti = timing640(out)
                assert ti["ready"] == 15 and (ti["ndState"] in (2, 3) if NEXT644 else ti["ndState"] == 2) and ti["ndSeen"] & (1 << 2), ti
                assert ti["startAtMs"] <= ti["startDoneMs"] <= ti["rxMs"] <= ti["synMs"], ti
                if NEXT660:
                    assert lw[80:83] == (1,0,0) and ti["flags"] & (1<<13), (lw[77:83],ti)
                    assert not ti["flags"] & ((1<<8)|(1<<10)|(1<<11)), ti
                else:
                    assert ti["naMatchMs"] is not None and ti["saMs"] is not None, ti
                if NEXT650:
                    assert ti["ndQueued"] == 0 and not (ti["ndSeen"] & (1 << 1)), ti  # 6.50 seeds REACHABLE immediately
                else:
                    assert ti["ndSeen"] & (1 << 1), ti  # SYN started INCOMPLETE resolution
            else:
                assert lw[:5] == (1,1,1,len(DATA637),1) and lw[6:10] == (7,0,5,0), ("cold",lw[:10])  # 6.39: +1 NA block
                assert lw[77] >= 1, ("cold", lw[77:79])
                if NEXT640:
                    ti = timing640(out)
                    assert ti["ready"] == 15 and ti["ndState"] == 2 and ti["ndSeen"] & (1 << 2), ti
                    assert ti["inMs"] <= ti["rxMs"] <= ti["synMs"] <= ti["saMs"] <= ti["acceptedMs"] <= ti["dataMs"], ti
                    assert ti["ndSeen"] & (1 << 1), ti  # SYN resolved an initially missing neighbour
            if NEXT642 and dll_base == 0x10000000:
                r = DllRunner(dll_base, "post_start", pre_blob)
                r.network_case = "late_na_retry"
                rc, out, stat = r.run_flow(pre_blob)
                lw_late = struct.unpack_from("<83I", out, LW637_OFF)
                ti_late = timing640(out)
                assert rc == stat[0] == 1, (dll_base, stat[0])
                assert r.server.service.start_writes == 4 and lw_late[7] == 3, (r.server.service.start_writes, lw_late[:10], ti_late)
                assert ti_late["naMatchMs"] is not None and ti_late["naMatchMs"] > ti_late["startAtMs"], ti_late
                assert ti_late["ndChanges"] >= 2 and not r.io.peer637.pending and not any(r.io.alt.values())
                print(f"{dll_base:#x} PASS: 6.42 post-start matching NA adds bounded fourth start", flush=True)
            if NEXT640:
                r = DllRunner(dll_base, "post_start", pre_blob)
                r.server.post_after_start = True
                rc, out, stat = r.run_flow(pre_blob)
                ti = timing640(out)
                st = struct.unpack_from("<5I", out, 2304 + SHIFT625)
                assert rc == stat[0] == 1, (dll_base, stat[0])
                assert ti["pollMsg"] >= 1 and ti["pollStored"] >= 1, (dll_base, ti)
                assert ti["pollStored"] == min(ti["pollMsg"], 4), ti
                assert ti["poll"] == ti["pollMsg"] + ti["pollTimeout"] + ti["pollError"], ti
                assert ti["ctl0Kind"] == 0x5001 and ti["ctl0Len"] == 11, ti
                assert ti["ctl0Ms"] >= ti["startDoneMs"], ti
                assert st[4] == ti["pollStored"], (st, ti["pollStored"])
                assert not r.io.peer637.pending and not any(r.io.alt.values())
                print(f"{dll_base:#x} PASS: 6.40-6.42 post-start control metadata recorded without retry", flush=True)
            if NEXT666:
                r = DllRunner(dll_base, "post_start", pre_blob)
                r.network_case = "idle"
                r.server.post_after_start = "avail666"
                rc, out, stat = r.run_flow(pre_blob)
                assert rc == stat[0] == 1 and r.server.service.start_writes == 3
                check_sends666(out, [1,4,2])
                assert timing640(out)["pollMsg"] == 7
                assert not r.io.peer637.pending and not any(r.io.alt.values())
                print(f"{dll_base:#x} PASS: 6.66 6s/15s timers, fifth-message 4300 retry, 7 polls with data", flush=True)
            print(f"{dll_base:#x} PASS: 637 concurrent control, SYN-ACK, {len(DATA637)} bytes, FIN, idle, malformed NTB, failed OUT open, cold cache, restore",flush=True)
        if NEXT617 and not NEXT637:
            cases = ("ncm617_no_mode", "ncm617_open_fail", "ncm617_timeout")
            if NEXT620:
                cases += ("mac_same", "mac_invalid", "mac_io")
            if NEXT621:
                cases += ("reply621",)
            if NEXT627:
                cases += ("mux627",)
            if NEXT628:
                cases += ("retry628",)
            for case in cases:
                r = DllRunner(dll_base, case, pre_blob, wrong_cert_pair=(wrong_cert, wrong_key))
                rc, out, stat = r.run_flow(pre_blob)
                assert rc == stat[0] == stat[23] == 1, (case, dll_base, stat)
                check_ncm617(r.io, out, case)
            print(f"6.{tl.VERSION % 100} mode {MODE617}, UIF {NCM_UIF}, data {NCM_DATA_IF} at {dll_base:#x}: MAC, TCP/info, invalid mode, OUT failure, timeout and restore OK", flush=True)
    print("Driver checks passed:", DRIVER_PATH.name, flush=True)
    if "--driver-only" not in sys.argv:
        run_end_to_end()


def check_sd_media():
    """Exercise SD-only failure paths without a phone or a physical card."""
    if not SD_STAGE:
        raise RuntimeError('SD stage required')

    class MediaWindow(PairHelperModel):
        def schedule(self):
            if any(op[0] == 'text' and '正在生成根密钥' in op[3] for op in self.ops):
                self.tick += 20
                self.events.append((0x113, 2, 0))
                return
            super().schedule()

        def run(self, call, u, args, readstr, uint):
            # End the session before USB registration to exercise report I/O only.
            if call == 'CryptAcquireContextW':
                self.err = 0x80090016
                return 0
            return super().run(call, u, args, readstr, uint)

    for base in (0x10000, 0x20000):
        for sc, child, expected in (
            ('wrongdir', False, 'CP10.ID'),
            ('bad_marker', False, 'CP10.ID'),
            ('sd_wrong_medium', False, 'CP10.ID'),
            ('sd_usb_busy', True, 'USB 空闲'),
            ('bad_marker', True, '测试 SD 卡'),
            ('cancel', True, '保留 SD 卡'),
        ):
            w = MediaWindow(sc, child, deterministic_rng(29))
            if sc == 'sd_wrong_medium':
                w.test_media_root = '\\USB Disk\\CEProbe\\'
            msg, logs, names = execute(HELPER_46 if child else LAUNCHER_46, sc, base, w)
            assert expected in msg and not w.started and not w.writes and not logs and not names, (sc, child, expected, msg, w.started, w.writes, logs, names)
            assert tl.TOP not in w.keys

        for sc in ('normal', 'wrong_disk', 'readonly', 'short', 'bad_readback', 'flush_error'):
            w = MediaWindow(sc, True, deterministic_rng(30))
            first = USB_DIR + 'QH01.TXT'
            w.files[first] = b'prior report'
            msg, logs, names = execute(HELPER_46, sc, base, w)
            assert w.files[first] == b'prior report' and not w.writes and tl.TOP not in w.keys
            assert w.retries == (1 if sc == 'normal' else 2), (sc, w.retries)
            if sc in ('normal','wrong_disk'):
                assert names == [USB_DIR+'QH02.TXT'] and logs[0].splitlines()[0].endswith(' / SD')
                assert '报告已保存并核对' in msg
                if sc == 'wrong_disk':
                    assert any('未识别测试 SD 卡' in view for view in w.views)
            else:
                assert not any('报告已保存并核对' in view for view in w.views)
                if sc == 'readonly':
                    assert not names and any('写保护' in view for view in w.views)
        print(f'PASS SD media: {base:#x}, 12 path, USB-busy, marker, cancel and save cases', flush=True)


def run_all():
    if SD_STAGE:
        check_sd_media()
        if "--media-only" in sys.argv:
            return
    print("1. Checking PE images...")
    check_pe()
    if NEXT617 and "--end-to-end-only" in sys.argv:
        return run_end_to_end()
    if NEXT60:
        return run_next60_all()
    if V1AUTH:
        return run_v1auth_all()

    if "--end-to-end-only" in sys.argv:
        return run_end_to_end()
    print(f"2. Running ARM keygen inside {HELPER_46}.EXE at 0x10000 & 0x50000...")
    pre_by_base = {}
    for base_addr, tag in ((0x10000, 17), (0x50000, 42)):
        class KeygenCapture(PairHelperModel):
            def run(self, call, u, args, readstr, uint):
                res = super().run(call, u, args, readstr, uint)
                if (
                    call == "RegSetValueExW"
                    and readstr(args[1]) == OWNER_46
                    and self.captured_pre is None
                ):
                    snap_mem = bytes(u.mem_read(tl.SNAP, SIZE_46))
                    self.captured_pre = snap_mem[PRE_OFF : PRE_OFF + PRE_SIZE]
                return res

            def schedule(self):
                visible = [o[3] for o in self.ops if o[0] == "text"]
                if any("正在生成根密钥" in s or "正在生成主机密钥" in s for s in visible):
                    self.tick += 20
                    self.events.append((0x113, 2, 0))
                    return
                if "现在接入已解锁的 iPhone" in visible:
                    self.tap(360, 430)
                    return
                super().schedule()

        cap_w = KeygenCapture("normal", True, deterministic_rng(tag))
        _, reports, _ = execute(HELPER_46, "normal", base=base_addr, window=cap_w)
        assert cap_w.captured_pre is not None and not cap_w.crypto_handles
        if MFI:
            assert struct.unpack_from("<3I", cap_w.captured_pre, 3152) == (1, 0, len(MFI_CERT_DER)), struct.unpack_from("<3I", cap_w.captured_pre, 3152)
        assert len(reports) == 1 and assess(reports[0]) == "NO_SECOND_CALLBACK"
        info = verify_arm_pre_certs(cap_w.captured_pre)
        pre_by_base[base_addr] = (cap_w.captured_pre, info)
    assert pre_by_base[0x10000][1]["host_id"] != pre_by_base[0x50000][1]["host_id"]

    # Negative helper keygen tests
    for neg_case in ("prov_fail", "rng_fail", "rng_equal"):
        class NegKeygenModel(PairHelperModel):
            def schedule(self):
                visible = [o[3] for o in self.ops if o[0] == "text"]
                if any("正在生成根密钥" in s or "正在生成主机密钥" in s for s in visible):
                    self.tick += 20
                    self.events.append((0x113, 2, 0))
                    return
                super().schedule()

        nm = NegKeygenModel(neg_case, True, deterministic_rng(5))
        _, texts, names = execute(HELPER_46, neg_case, base=0x10000, window=nm)
        assert len(texts) == 1 and names == [USB_DIR + tl.REPORT + "01.TXT"]
        assert assess(texts[0]) == "KEYGEN" and "prep46=0" in texts[0] and "preWiped=1" in texts[0]

    print(f"3. Testing {DRIVER_PATH.name} at 0x10000000 & 0x32000000 vs pyOpenSSL TLS 1.2 mock server...")
    pre_blob, pre_info = pre_by_base[0x10000]
    root_x = x509.load_der_x509_certificate(pre_info["root_der"])
    wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrong_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([]))
        .issuer_name(x509.Name([]))
        .public_key(wrong_key.public_key())
        .serial_number(99)
        .not_valid_before(root_x.not_valid_before_utc)
        .not_valid_after(root_x.not_valid_after_utc)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(pre_info["root_priv"], hashes.SHA256())
    )

    cases = [
        ("ok", 1, 1),
        ("suite_ecdhe_sha384", 1, 1),
        ("suite_rsa_fallback", 1, 1),
        ("tiny_frames", 1, 1),
        ("spki_pub", 1, 1),
        ("pending_then_ok", 1, 1),
        ("locked_then_ok", 1, 1),
        ("denied", 14, 6),
        ("locked_timeout", 14, 7),
        ("pending_timeout", 14, 8),
        ("remote_error", 14, 10),
        ("bplist_err", 14, 4),
        ("bad_devpub", 14, 5),
        ("pre_not_ready", 14, 2),
        ("start_session_error", 14, 10),
        ("no_ssl", 14, 11),
        ("bad_server_cert", 14, 12),
        ("wrong_server_key", 14, 13),
        ("tls_query_error", 14, 14),
        ("stop_session_error", 14, 15),
        ("stop_during_pending", 9, 9),
    ]
    codes={"kit_invalid":2,"kit_limit":3,"kit_denied":4,"kit_error":5,"kit_missing":6,
           "kit_zero":6,"kit_high":6,"kit_type":6,"kit_echo":6,"kit_conflict":6,
           "kit_plain":1,"kit_noflag":1,"kit_idle":1,"kit_silent":1,"kit_badntb":1}
    if KIT:
        cases.extend((name,6 if name in ("kit_idle","kit_silent") else 1,1) for name in codes)
    svc_fail = {"svc_reserved":3,"svc_refused":4,"svc_timeout":4,
                "svc_stall":5,"svc_bad_cert":5,"svc_wrong_key":6,"svc_no_close":7,
                "svc_interleave":1}
    if KTLS:
        cases.extend((name,1,1) for name in svc_fail)
    sync_expect = {"syn_marker":1,"syn_split":1,"syn_no_desc":1,"syn_timeout":3,
                   "syn_truncated":3,"syn_marker_only":3,"syn_bad_marker":5,"syn_header":5,
                   "syn_oversize":6,"syn_partial_desc":6,"syn_checksum":7,"syn_reset":8,
                   "syn_wrong_ack":9,"syn_window":10,"syn_duplicate":10}
    if ISYN:
        cases.extend((name,1,1) for name in sync_expect)
    cm_expect={"cm_tail":1,"cm_merged":1,"cm_split":1,"cm_concat":1,"cm_ack":1,"cm_repeat":1,
               "cm_auth":1,"cm_status":1,"cm_ident":1,"cm_other":1,"cm_v1":2,"cm_id":2,
               "cm_timeout":3,"cm_partial":3,"cm_badhead":5,"cm_badlen":6,"cm_badcheck":7,
               "cm_reset":8,"cm_seq":9,"cm_wrong":10,"cm_short":11,"cm_magic":11,
               "cm_twice":12,"cm_changed":12,"cm_bound":13}
    if V158:
        cm_expect.update(cm_v1=1, cm_v2=2, cm_cert_split=1, cm_challenge=1,
                         cm_challenge_split=1, cm_cert_short=3, cm_challenge_badcheck=7)
    if CSM:
        cases.extend((name,1,1) for name in cm_expect)
    id_expect={"id_accepted":1,"id_reject":2,"id_auth":3,"id_other":4,"id_param":5,
               "id_timeout":6,"id_checksum":7,"id_reset":7,"id_ack_wrong":8,"id_seq":8,"id_session":8,
               "id_bad_length":9,"id_bad_tlv":9,"id_bad_magic":9,"id_large":9,"id_again":12,
               "id_notice":13,"id_follow_notice":1,"id_follow_status":1,"id_follow_other":1,
               "id_follow_bad":1,"id_ack":1,"id_split":1}
    if DESC:
        id_expect["id_power_reject"]=2
    if CAPS:
        id_expect.update(id_empty6=2, id_split6=2, id_lists=2, id_unknown6=2,
                         id_tail6=2, id_extra6=2, id_odd6=9, id_odd7=9)
    if POWER:
        id_expect.update(id_legacy=2, id_battery=14, id_battery_high=9, id_battery_dup=9,
                         id_battery_trunc=9, id_battery_size=9, id_battery_tail=9, id_battery_empty=9,
                         id_battery_after=1, id_battery_after_bad=1, id_battery_split=1, id_battery_zero=1)
    if IDENT and not V158:
        cases=[(name,1,1) for name in id_expect]+cases
    if MFI:
        cases=[c for c in cases if not c[0].startswith("id_") or c[0] in (
            "id_reject","id_timeout","id_auth","id_other","id_bad_length","id_checksum")]
        cases += [(name,1,1) for name in (
            "auth_ok","auth_reject","auth_timeout","auth_cert_only","auth_bad_challenge")]
    print("DLL cases per base",len(cases),flush=True)
    bases=(0x10000000, 0x32000000)
    if "--first-base" in sys.argv: bases=bases[:1]
    if "--second-base" in sys.argv: bases=bases[1:]
    for dll_base in bases:
        print("driver base",hex(dll_base),flush=True)
        if DESC:
            check_initial_modes(dll_base)
        if INIT:
            check_post_modes(dll_base, pre_blob)
        for case, want_rx3, want_pair_res in cases:
            if CSM and case in ("id_accepted","ok","kit_invalid","svc_reserved","syn_marker","cm_tail"):
                print("starting case group", case, flush=True)
            use_pre = bytes(PRE_SIZE) if case == "pre_not_ready" else pre_blob
            r = DllRunner(dll_base, case, use_pre, wrong_cert_pair=(wrong_cert, wrong_key))
            rc, out, stat = r.run_flow(use_pre)
            assert rc == 1
            rx3_result = struct.unpack_from("<I", out, 1772)[0]
            assert rx3_result == want_rx3, (case, hex(dll_base), rx3_result, want_rx3, stat)
            assert stat[0] == want_pair_res, (case, hex(dll_base), stat[0], want_pair_res, stat)
            if KIT:
                sent,result,mode,n,ms=struct.unpack_from("<5I",out,KIT_OFF)
                if want_pair_res==1:
                    assert (sent,result)==(1,codes.get(case,1)) and n>0,(case,result)
                    assert mode==(0 if result!=1 or case=="kit_noflag" else 1 if case=="kit_plain" else 2)
                    assert not r.io.handles and not r.io.pipe and r.io.alt=={3:0,5:0}
                    assert struct.unpack_from("<I",out,1828)[0]==(6 if case=="kit_idle" else 1)
                    assert b"SECRET" not in out
                    if KTLS:
                        svc = struct.unpack_from("<11I",out,SVC_OFF)
                        expected = 0 if result!=1 else 2 if mode!=2 else svc_fail.get(case,1)
                        assert svc[0]==expected,(case,svc,expected)
                        assert r.server.svc_request_count == int(expected not in (0,2,3)),case
                        if expected==1:
                            assert svc[1:3]==(1,771) and svc[4:9]==(1,1,1,0,0),(case,svc)
                            assert r.server.service.server_closed and not r.server.service.tcp_open
                            assert r.server.service.first_random != r.server.first_random
                            if case=="svc_interleave": assert svc[10]==1
                        elif expected in (0,2,3):
                            assert not any(svc[1:]), (case,svc)
                        elif expected==6:
                            assert not svc[4] and svc[6]
                elif case!="stop_session_error": assert not sent and not result
            if ISYN:
                sync=struct.unpack_from("<12I",out,SYN_OFF)
                peer=struct.unpack_from("<I",out,SVC_OFF+4*4)[0]
                writes=r.server.service.syn_writes if r.server.service else 0
                if peer:
                    want=sync_expect.get(case,1)
                    assert sync[0]==want and sync[1]==1,(case,sync,want)
                    assert writes==(3 if case in ("cm_repeat","cm_twice") else 2 if want==1 else 1),(case,sync,writes)
                    assert sync[4:6]==((1,1) if want==1 else (0,0)),(case,sync)
                    if want==1:
                        assert sync[6:8]==(4,4096)
                        assert sync[8:10]=={"cm_v1":(1,1),"cm_v2":(1,2),"cm_id":(1,CONTROL_VERSION),
                                            "syn_no_desc":(0,0)}.get(case,(3,CONTROL_VERSION)),(case,sync)
                        assert sync[2]==int(case in ("syn_marker","syn_split"))
                else:
                    assert not any(sync) and not writes,(case,sync,writes)
            if CSM:
                cm=struct.unpack_from("<9I",out,CM_OFF)
                if sync[0]!=1:
                    assert not any(cm),(case,cm)
                else:
                    want_cm=2 if case=="syn_no_desc" else cm_expect.get(case,1)
                    assert cm[0]==want_cm,(case,cm,want_cm)
                    if want_cm==1:
                        auth_case = case in ("cm_auth","cm_cert_split","cm_challenge","cm_challenge_split")
                        assert cm[1]==(2 if auth_case else {"cm_status":3,"cm_ident":4,"cm_other":5}.get(case,1)),(case,cm)
                        assert cm[2]==(20 if auth_case else 10 if case=="id_param" else 6)
                        assert cm[3]==(12 if case=="cm_concat" else cm[2])
                        assert cm[4:8]==(3 if case in ("cm_split","cm_cert_split","cm_challenge_split") else 1,
                                         int(case=="cm_ack"),int(case=="cm_repeat"),0)
                    else: assert not cm[1]
            if IDENT:
                ident=struct.unpack_from("<13I",out,ID_OFF)
                count=r.server.service.id_writes if r.server.service else 0
                if V158:
                    expected_request={"cm_auth":1,"cm_cert_split":1,"cm_challenge":2,"cm_challenge_split":2}.get(case,0)
                    assert struct.unpack_from("<I",out,ID_OFF+68)[0]==expected_request,(case,cm)
                    assert not any(out[ID_OFF:ID_OFF+68]),case
                if V158 or cm[:2]!=(1,1):
                    assert not any(ident) and not count,(case,ident,count)
                else:
                    expected=id_expect.get(case,5 if case in ("cm_tail","cm_concat") else 1)
                    assert ident[0]==expected and count==ident[1]==int(expected!=5),(case,ident,expected,count)
                    if expected==1:
                        assert ident[2]==(178 if POWER else 182 if CAPS else 176 if MFI else 172 if DESC else 161) and ident[4]==6
                        follow_expect={"id_follow_notice":2,"id_follow_status":3,"id_follow_other":4,
                                       "id_accepted":5,"id_follow_bad":6}
                        if POWER:
                            follow_expect.update(id_battery_after=7, id_battery_after_bad=6,
                                                 id_battery_split=7, id_battery_zero=7)
                        if MFI: follow_expect["auth_timeout"]=5
                        assert ident[11]==follow_expect.get(case,1),(case,ident)
                    if expected==2:
                        if case in ("id_empty6", "id_split6", "id_tail6", "id_extra6", "id_unknown6"):
                            assert ident[7:9] == (64,0) and ident[12] == 0
                        elif case == "id_lists":
                            assert ident[7:9] == (192,0) and ident[12] == (8 if POWER else 56)
                            assert ident[3] == ident[4] == (20 if POWER else 24)
                        elif case == "id_legacy":
                            assert ident[7:9] == (192,0) and ident[12] == 16
                        elif case=="id_power_reject":
                            assert ident[3:5]==(14,14) and ident[7:9]==(768,0) and ident[12]==0
                        else:
                            assert ident[7:9]==(384,1) and ident[12]==3
            if CAPS:
                if POWER:
                    assert struct.unpack_from("<I",out,ID_OFF+64)[0]==int(bool(count)),case
                cancel, err, rejected = struct.unpack_from("<3I", out, ID_OFF+52)
                want = 3 if case in ("id_tail6", "id_extra6") else 1 if ident[0]==2 else 0
                assert (cancel,err,rejected)==(want,0,{"id_lists":3,"id_unknown6":4,"id_legacy":4}.get(case,0)), (case,cancel,err,rejected)
                assert getattr(r.server.service, "cancel_seen", False) == (want==1), case
            if MFI and case in ("auth_ok","auth_reject","auth_timeout","auth_cert_only","auth_bad_challenge"):
                auth=struct.unpack_from("<8I",out,2124)
                expect={"auth_ok":(1,len(MFI_CERT_DER),32,64,2,0),
                        "auth_reject":(2,len(MFI_CERT_DER),0,0,1,0),
                        "auth_timeout":(4,0,0,0,0,3),
                        "auth_cert_only":(3,len(MFI_CERT_DER),0,0,1,3),
                        "auth_bad_challenge":(5,len(MFI_CERT_DER),20,0,1,0)}.get(case)
                assert auth[:6]==expect,(case,auth,expect)
            assert stat[23] == 1, f"dllWiped must be 1 on every path ({case})"
            if want_pair_res == 1:
                assert stat[15] == 771 and stat[18] == 1 and stat[19] == 1 and stat[20] == 1 and stat[22] == 1
                assert r.server.query_seen and r.server.stop_seen

    if "--driver-only" in sys.argv:
        print("ARM driver checks passed", LAUNCHER_46)
        return
    run_end_to_end()


def run_end_to_end(*, rejection_only=False):
    if rejection_only and (not CAPS or V158):
        raise ValueError("The rejection replay requires --caps56")
    high = 0x18000 if POWER and not V158 else 0x20000 if MFI else 0x30000 if KTLS else 0x50000  # keep the large launcher below GATE/stack
    print(f"4. Testing launcher {LAUNCHER_46}.EXE & end-to-end {HELPER_IMAGE.stem} + {DRIVER_PATH.stem} flow (0x10000 & {high:#x})...")
    for base_addr in ((high,) if rejection_only else (0x10000, high)):
        alt_mode = base_addr == 0x30000 or (POWER and base_addr == high)
        launch_cases = ("old_yes", "old_mixed", "cleanup", "decline", "reuse")
        if KTLS:
            launch_cases += ("old_all", "old_nochange")
        for sc in (() if rejection_only else launch_cases):
            lw = PairHelperModel(sc, False, deterministic_rng(7))
            msg, _, _ = execute(LAUNCHER_46, sc, base=base_addr, window=lw)
            n = len(lw.legacy)
            left = set(lw.legacy) & set(lw.files)
            if KTLS and sc in ("old_yes","old_nochange"):
                assert any("连接一次 CarKit 服务" in m for m in lw.messages)
            if sc == "old_all":
                assert f"已删除 {n} 个，未确认 0 个" in msg and not left and not lw.started, (msg, n, lw.cleanup_counts, sorted(left))
            elif sc == "old_nochange":
                assert len(left)==n and not lw.started
            elif sc == "old_yes":
                assert not left and lw.cleanup_counts == (n, 0) and lw.started
            elif sc == "old_mixed":
                assert len(left) == 3 and f"已删除 {n-3} 个，未确认 3 个" in msg and not lw.started
            elif sc == "cleanup":
                assert not lw.started and DLL_46 not in lw.files and lw.temp not in lw.files
            elif sc == "decline":
                assert not lw.started and DLL_46 not in lw.files
            elif sc == "reuse":
                assert lw.started

        class FullE2EModel(PairHelperModel):
            flow_case = "pending_then_ok"

            def schedule(self):
                visible = [o[3] for o in self.ops if o[0] == "text"]
                if any("正在生成根密钥" in s or "正在生成主机密钥" in s for s in visible):
                    self.tick += 20
                    self.events.append((0x113, 2, 0))
                    return
                if "现在接入已解锁的 iPhone" in visible:
                    self.where = "phone"
                    self.activated = True
                    self.tick += 1100
                    snap_blob = bytes(self.u.mem_read(tl.SNAP, SIZE_46))
                    if NEXT617:
                        assert struct.unpack_from("<I", snap_blob, DIAG617_OFF) == (MODE617,)
                    # Run callback 1 (Config 3) preserving pairPre!
                    self._dll_runner = DllRunner(0x81000000, self.flow_case, snap_blob[PRE_OFF : PRE_OFF + PRE_SIZE])
                    if NEXT640:
                        self._dll_runner.server.post_after_start = "tail666" if NEXT666 else True
                    if INIT and alt_mode:
                        self._dll_runner.io.mode_reply = bytes((3, 3, 3, 0))
                    self._dll_runner._setup_config(3, snap_blob[PRE_OFF : PRE_OFF + PRE_SIZE])
                    self._dll_runner.cpu.mem_write(MAPPING, snap_blob + b"end!")
                    self._dll_runner.write(SCRATCH + 1024, 1)
                    assert self._dll_runner.call(self._dll_runner.attach, 1234, SCRATCH, 0, 0, SCRATCH + 1024, 0, 0) == 1
                    self.u.mem_write(tl.SNAP, bytes(self._dll_runner.cpu.mem_read(MAPPING, SIZE_46)))
                    self.events.append((0x113, 2, 0))
                    return
                if "等待手机自动重连" in visible:
                    self.second = True
                    snap_blob = bytes(self.u.mem_read(tl.SNAP, SIZE_46))
                    self._dll_runner.cpu.mem_write(MAPPING, snap_blob + b"end!")
                    self._dll_runner._setup_config(6 if NEXT644 else 5, snap_blob[PRE_OFF : PRE_OFF + PRE_SIZE])
                    if POST and alt_mode:
                        self._dll_runner.io.mode_reply = bytes((6, 3, 3, 0))
                    self._dll_runner.write(SCRATCH + 1024, 1)
                    assert self._dll_runner.call(self._dll_runner.attach, 1234, SCRATCH, 0, 0, SCRATCH + 1024, 0, 0) == 1
                    out_blob = bytes(self._dll_runner.cpu.mem_read(MAPPING, SIZE_46))
                    assert not any(out_blob[PRE_OFF : PRE_OFF + PRE_SIZE])
                    self.u.mem_write(tl.SNAP, out_blob)
                    self.events.append((0x113, 2, 0))
                    return
                super().schedule()

        if CAPS and not V158 and base_addr == high:
            # The phone response is synthetic, modeled on the MF01 field summary.
            rejected = FullE2EModel("normal", True, deterministic_rng(98))
            rejected.flow_case = "id_empty6"
            msg, reports, names = execute(HELPER_46, "normal", base=base_addr, window=rejected)
            assert names == [USB_DIR + tl.REPORT + "01.TXT"] and len(reports) == 1
            log = reports[0]
            assert assess(log) == "IDENT_REJECTED", assess(log)
            assert "设备识别被拒绝，请保存报告" in msg
            assert f"idResult=2 sent=1 tx={178 if POWER else 182} rx=10 length=10" in log
            if POWER: assert "powerCheck=1" in log
            assert "mask=64 other=0 follow=0 rejectedCaps=0 cancel=1 cancelIO=0 rejectedSent=0" in log
            assert "authResult=" not in log and "SECRET" not in log
            assert rejected._dll_runner.server.service.cancel_seen
            assert "RuleAbsent=1 cleanupCode=0" in log and "dllRemoved=1" in log
            print("Field 6 rejection, single cancel, cleanup and report OK", flush=True)
            if rejection_only:
                return
        fm = FullE2EModel("normal", True, deterministic_rng(99))
        cert_case = V158 and base_addr == high
        if cert_case:
            fm.flow_case = "pending_cert"
        report_name = USB_DIR + tl.REPORT + "01.TXT"
        if NEXT621 or (NEXT619 and not NEXT620) or (NEXT617 and MODE617 == 2):
            fm.files[report_name] = b"preserve mode A"
        msg, reports, names = execute(HELPER_46, "normal", base=base_addr, window=fm)
        if NEXT621 or (NEXT619 and not NEXT620) or (NEXT617 and MODE617 == 2):
            assert fm.files[report_name] == b"preserve mode A"
            report_name = USB_DIR + tl.REPORT + "02.TXT"
        assert names == [report_name] and len(reports) == 1
        import os
        if NEXT666 and os.environ.get("SAVE_SD666_REPORT"):
            # Only metadata generated by this local synthetic model. No overwrites.
            with (SD_STAGE / f"sim666_{base_addr:x}.txt").open("xb") as tmp:
                tmp.write(reports[0].encode("utf-16"))
        if not NEXT666 and os.environ.get("SAVE_SD640_REPORT") and NEXT640:
            (ROOT / ".build" / ("sd640_sample_%x.TXT" % base_addr)).write_bytes(reports[0].encode("utf-8"))
        if NEXT640:
            log640 = reports[0]
            report_limit = 40960 if NEXT666 else 16384
            expected_header = ("CEProbe 6.68 / " if NEXT668 else "CEProbe 6.67 / " if NEXT667 else "CEProbe 6.66 / " if NEXT666 else "CEProbe 6.65 / " if NEXT665 else "CEProbe 6.64 / " if NEXT664 else "CEProbe 6.63 / " if NEXT663 else "CEProbe 6.62 / " if NEXT662 else "CEProbe 6.61 / " if NEXT661 else "CEProbe 6.60 / " if NEXT660 else "CEProbe 6.59 / " if NEXT659 else "CEProbe 6.58 / " if NEXT658 else "CEProbe 6.57 / " if NEXT657 else "CEProbe 6.56 / " if NEXT656 else "CEProbe 6.55 / " if NEXT655 else "CEProbe 6.54 / " if NEXT654 else "CEProbe 6.53 / " if NEXT653 else "CEProbe 6.52 / " if NEXT652 else "CEProbe 6.51 / " if NEXT651 else "CEProbe 6.50 / " if NEXT650 else "CEProbe 6.49 / " if NEXT649 else "CEProbe 6.48 / " if NEXT648 else "CEProbe 6.47 / " if NEXT647 else "CEProbe 6.46 / " if NEXT646 else "CEProbe 6.45 / " if NEXT645 else "CEProbe 6.44 / " if NEXT644 else "CEProbe 6.43 / " if NEXT643 else "CEProbe 6.42 / " if NEXT642 else "CEProbe 6.41 / " if NEXT641 else "CEProbe 6.40 / ")
            assert log640.splitlines()[0].startswith(expected_header) and log640.splitlines()[0].endswith(" / SD")
            for token in ("lwTFlags=520959" if NEXT660 else "lwTFlags=524287", "lwTReady=15",
                          "lwTPollMsg=7" if NEXT666 else "lwTPollMsg=1",
                          "lwTPollStored=4" if NEXT666 else "lwTPollStored=1",
                          "lwTCtl0Kind=20481", "lwTCtl0Len=11", "startSeqCount=4" if NEXT666 else "startSeqCount=1"):
                assert token in log640.split(), token
            if NEXT645:
                from timing644 import analyze644
                assert assess(log640) == "HOST637_TCP_DATA", assess(log640)
                base644 = "\n".join(
                    line for line in log640.replace("CEProbe 6.68 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.67 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.66 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.65 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.64 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.63 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.62 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.61 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.60 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.59 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.58 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.57 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.56 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.55 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.54 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.53 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.52 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.51 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.50 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.49 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.48 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.47 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.46 / ", "CEProbe 6.44 / ", 1).replace("CEProbe 6.45 / ", "CEProbe 6.44 / ", 1).splitlines()
                    if not line.startswith(("trace666Polls=", "P66 ", "S66 ", "lwS645Armed=", "lwN646InTry=", "lwN647FirstEth=", "lwN648LastRxMs=", "lwN649ReqCount=", "lwN651M1Method=", "lwN652", "lwN653", "lwN654", "lwN655", "lwN656", "lwN657", "lwN658", "lwN660", "lwN667", "trace668", "A68 ", "N68 ", "lw61", "lw62", "lw63"))
                )
                timed = analyze644(base644)
                assert timed["start"]["sends"] == 1 and timed["start"]["retries"] == 0, timed
                assert timed["config6"]["activeConfig"] == 6, timed
                assert timed["config6"]["ncmUif"] == 3, timed
                assert timed["config6"]["companionReply"] == 0, timed
                assert "lwS645Armed=1" in log640.split(), log640
                for k645 in ("lwS645Svc=", "lwS645InMs=", "lwS645MaxNoIn=",
                             "lwS645OutTo=", "lwS645OutStop=", "lwS645InTo=", "lwS645InStop=",
                             "lwS645OutMaxMs=", "lwS645PollMs=", "lwS645MaxPoll="):
                    assert k645 in log640, k645
                if NEXT646:
                    kv646 = dict(tok.split("=", 1) for tok in log640.split() if tok.startswith("lwN646") and "=" in tok)
                    assert int(kv646["lwN646InOk"]) >= 3 and int(kv646["lwN646InErr"]) == 0, kv646
                    assert int(kv646["lwN646FltOk"]) >= 3 and int(kv646["lwN646FltErr"]) == 0, kv646
                    assert int(kv646["lwN646IntOpen"]) == 1 and int(kv646["lwN646IntEvt"]) >= 2, kv646
                    assert int(kv646["lwN646LinkUp"]) >= 1 and int(kv646["lwN646Speed"]) >= 1 and int(kv646["lwN646Restate"]) >= 1, kv646
                if NEXT647:
                    kv647 = dict(tok.split("=", 1) for tok in log640.split() if tok.startswith("lwN647") and "=" in tok)
                    assert int(kv647["lwN647FirstEth"]) == 0x0806, kv647
                    assert int(kv647["lwN647Arp"]) == 1 and int(kv647["lwN647Ipv4"]) == 4 and int(kv647["lwN647OtherEth"]) == 1, kv647
                    assert int(kv647["lwN647V4Udp"]) == 2 and int(kv647["lwN647V4Tcp"]) == 1, kv647
                    assert int(kv647["lwN647V4Syn"]) == 1 and int(kv647["lwN647V4Syn7000"]) == 1, kv647
                    assert int(kv647["lwN647V4Icmp"]) == 1 and int(kv647["lwN647V4Dhcp"]) == 1 and int(kv647["lwN647V4Mdns"]) == 1, kv647
                if NEXT648:
                    kv648 = dict(tok.split("=", 1) for tok in log640.split() if tok.startswith("lwN648") and "=" in tok)
                    assert int(kv648["lwN648LastRxMs"]) > 0, kv648
                    assert int(kv648["lwN648PostAccBlocks"]) >= 1 and int(kv648["lwN648PostAccV6"]) >= 1, kv648
                    assert (int(kv648["lwN648TcpFlags"]) & 0x12) == 0x12, kv648
                    assert int(kv648["lwN648TcpMaxPay"]) >= len(DATA637), kv648
                    assert int(kv648["lwN648FirstMethod"]) >= 1, kv648
                if NEXT649:
                    kv649 = dict(tok.split("=", 1) for tok in log640.split() if tok.startswith("lwN649") and "=" in tok)
                    assert len(kv649) == 14, kv649
                    assert int(kv649["lwN649ReqCount"]) >= 1, kv649
                    assert int(kv649["lwN649LastErr"]) == 0, kv649
                if NEXT651:
                    kv651 = dict(tok.split("=", 1) for tok in log640.split() if tok.startswith("lwN651") and "=" in tok)
                    assert len(kv651) == 6, kv651
                    assert int(kv651["lwN651M4MfiErr"]) == 0, kv651
                if NEXT652:
                    from driver.iphone.first652 import FIELDS
                    kv652 = {k: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                    if tok.startswith("lwN652"))}
                    assert set(kv652) == set(FIELDS), kv652
                    assert kv652["lwN652PaySeg"] and kv652["lwN652PayMatch"], kv652
                    assert kv652["lwN652RecvCalls"] and kv652["lwN652RecvBytes"] >= len(DATA637)
                    assert kv652["lwN652StateMask"] & 16 and kv652["lwN652PeakActive"] >= 1
                    assert len(log640) < report_limit-1 and log640.rstrip().endswith("[END]")
                if NEXT653:
                    from driver.iphone import delivery653
                    kv653 = {k: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                    if tok.startswith("lwN653"))}
                    assert set(kv653) == set(delivery653.FIELDS), kv653
                    assert sum(kv653["lwN653Rx"+pos] for pos in ("Next","Old","Ahead","Overlap")) == kv652["lwN652PayMatch"]
                    assert kv653["lwN653AckBytes"] <= kv653["lwN653GenLen"]
                    assert kv653["lwN653UniqueBytes"] <= kv653["lwN653GenLen"]
                if NEXT654:
                    from driver.iphone import events654
                    kv654 = {k: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                    if tok.startswith("lwN654"))}
                    assert set(kv654) == set(events654.FIELDS)
                    assert kv654["lwN654PayNo"] and kv654["lwN654PayCheck"] == 1
                    assert kv654["lwN654PayDelivered"] == len(DATA637)
                    assert not kv654["lwN654RstNo"]
                if NEXT655:
                    from driver.iphone import verify655
                    kv655 = {k: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                    if tok.startswith("lwN655"))}
                    assert set(kv655) == set(verify655.FIELDS), kv655
                if NEXT656:
                    from driver.iphone import postm4_656
                    kv656 = {k: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                    if tok.startswith("lwN656"))}
                    assert set(kv656) == set(postm4_656.FIELDS), kv656
                    assert kv656["lwN656RespWriteOk"] <= kv656["lwN656RespCalls"], kv656
                if NEXT657:
                    from driver.iphone import postm4_657
                    kv657 = {k: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                    if tok.startswith("lwN657"))}
                    assert set(kv657) == set(postm4_657.FIELDS), kv657
                    assert kv657["lwN657NsForUs"] >= 1 and kv657["lwN657NaQueued"] >= 1, kv657
                if NEXT658:
                    from driver.iphone import postm4_658
                    kv658 = {k: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                    if tok.startswith("lwN658"))}
                    assert set(kv658) == set(postm4_658.FIELDS), kv658
                    assert kv658["lwN658WindowMs"] == 60000, kv658
                if NEXT660:
                    from driver.iphone import link660
                    kv = {k[6:]: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                    if tok.startswith("lwN660"))}
                    assert set("lwN660"+k for k in kv) == set(link660.FIELDS), kv
                    assert kv["Mode"] == kv["Skip"] == 1 and kv["First6"] == 2, kv
                    assert kv["PreSynUs"] == kv["PreSyn6"] == kv["PreSynNa"] == 1, kv
                    assert kv["PreSynV4"] == 4 and kv["PreSynArp"] == kv["PreSynDhcp"] == 1, kv
                    assert kv["First6Ms"] == kv["UsMs"] == kv["NaQMs"] <= kv["NaFullMs"], kv
                    assert kv["NaFullMs"] <= kv["SaQMs"] <= kv["SaLastMs"] <= kv["AckMs"], kv
                    assert kv["SaQ"] == kv["AckSeen"] == kv["SaAtAck"] == kv["SynAtAck"] == 1, kv
                    assert kv["SaAtAccept"] == kv["SynAtAccept"] == 1 and kv["Sa2Ms"] == 0, kv
                    from driver.iphone.pair_check import summary as report_summary
                    diagnostic = report_summary(log640, details=True)
                    assert "link660=peer-first phase=APP_DATA" in diagnostic, diagnostic.splitlines()[:2]
                    assert "saAtAck=1 saAtAccept=1" in diagnostic
                    assert "sa2Usb=-" in diagnostic and "portAck=-" not in diagnostic
                    for changed in ("lwN660Skip=0", "lwN660Skip=2", "lwN660Skip=1 lwN660Skip=1", ""):
                        bad660 = log640.replace("lwN660Skip=1", changed, 1)
                        assert assess(bad660) == "POST_AUTH_NCM_INCOMPLETE", changed
                    assert len(log640) < report_limit and "[END]" in log640, len(log640)
                    print("PASS 6.60 peer-first, handshake timeline, report chars:", len(log640), flush=True)
                if NEXT661:
                    from driver.iphone import link661
                    kv61 = {k[4:]: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                       if tok.startswith("lw61"))}
                    assert set("lw61" + k for k in kv61) == set(link661.FIELDS), kv61
                    assert kv61["Ns0F"] & link661.N661_SEEN, kv61
                    assert kv61["Ns0F"] & link661.N661_NA_USB_OK, kv61
                    assert kv61["PostAppRx"] >= 1 and kv61["PostV6In"] >= 1, kv61
                    assert "ns661 ns0@" in diagnostic and "post661 stage=APP_DELIVERED" in diagnostic, diagnostic.splitlines()[:4]
                    assert len(log640) < report_limit-1 and log640.rstrip().endswith("[END]"), len(log640)
                    print("PASS 6.61 per-NS attribution + post-accept boundary, report chars:", len(log640), flush=True)
                if NEXT662:
                    from driver.iphone import link662
                    kv62 = {k[4:]: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                       if tok.startswith("lw62"))}
                    assert set("lw62" + k for k in kv62) == set(link662.FIELDS), kv62
                    sa0 = kv62["Sa0F"]
                    for bit in (link662.S662_QUEUED, link662.S662_SUB_OK, link662.S662_USB_OK,
                                link662.S662_ETH_OK, link662.S662_IP_OK, link662.S662_PORT_OK,
                                link662.S662_ACK_OK, link662.S662_CSUM_OK, link662.S662_NCM_OK,
                                link662.S662_RETX_SAME, link662.S662_IN_REARM_OK):
                        assert sa0 & bit, (hex(sa0), hex(bit))
                    assert kv62["AckCand"] >= 1 and kv62["AckIn"] >= 1, kv62
                    assert kv62["AckF"] & link662.A662_WIN_ACC, kv62
                    assert "sa662 sa0(usbOk,e=1,i=1,p=1,a=1,c=1,n=1,r=1" in diagnostic, diagnostic.splitlines()[:2]
                    assert "ack662 stage=APP_DATA" in diagnostic, diagnostic.splitlines()[:3]
                    assert len(log640) < report_limit-1 and log640.rstrip().endswith("[END]"), len(log640)
                    print("PASS 6.62 SYN-ACK check + ACK window + 4-way attribution, report chars:", len(log640), flush=True)
                if NEXT663:
                    from driver.iphone import link663
                    kv63 = {k[4:]: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                       if tok.startswith("lw63"))}
                    assert set("lw63" + k for k in kv63) == set(link663.FIELDS), kv63
                    assert kv63["P6"] >= 1 and kv63["Tcp7k"] >= 1, kv63
                    assert len(log640) < report_limit-1 and log640.rstrip().endswith("[END]"), len(log640)
                    print("PASS 6.63 post-accept IPv6 classifier, report chars:", len(log640), flush=True)
                if NEXT664:
                    kv653 = {k[6:]: int(v) for k, v in (tok.split("=", 1) for tok in log640.split()
                                                        if tok.startswith("lwN653"))}
                    assert kv653["GenWorkMs"] <= 20, kv653
                    assert len(log640) < report_limit-1 and log640.rstrip().endswith("[END]"), len(log640)
                    print("PASS 6.64 pre-SRP at boot (GenWorkMs=%d), report chars:" % kv653["GenWorkMs"], len(log640), flush=True)
                if NEXT666:
                    from driver.iphone import link666
                    trace = link666.analyze(log640)
                    assert trace["sends"] == [(0, "IN_ARMED", 0)], trace["sends"]
                    assert tuple(m[1:] for m in trace["control"]) == TAIL666, trace["control"]
                    assert "lwTPollMore=3" in log640.split() and "trace666Lost=0" in log640.split()
                    assert len(log640) < 40959 and log640.rstrip().endswith("[END]")
                    print("PASS 6.66 complete startup trace (7 control messages, no loss), chars:", len(log640), flush=True)
                    if NEXT668:
                        from driver.iphone import link668
                        assert "trace668Starts=1" in log640.split() and link668.consistent(log640.splitlines())
                        sd = link668.details(log640)
                        assert "startup668 attempts=1 lost=0" in sd and "=REACHABLE" in sd and "=STALE" in sd
                        print("PASS 6.68 startup snapshots + NDP transitions", flush=True)
                if NEXT665:
                    assert len(log640) < report_limit-1 and log640.rstrip().endswith("[END]"), len(log640)
                    print("PASS 6.65 async M3 SRP chunking, report chars:", len(log640), flush=True)

            elif NEXT644:
                from timing644 import analyze644
                timed = analyze644(log640)
                assert timed["start"]["sends"] == 1 and timed["start"]["retries"] == 0, timed
                assert timed["config6"]["activeConfig"] == 6, timed
                assert timed["config6"]["ncmUif"] == 3, timed
                assert timed["config6"]["companionReply"] == 0, timed
            elif NEXT643:
                from timing643 import analyze643
                timed = analyze643(log640)
                assert timed["start"]["peerSeenBeforeStart"] is True, timed
                assert timed["start"]["sends"] == 1 and timed["start"]["retries"] == 0, timed
            elif NEXT642:
                from timing642 import analyze642
                timed = analyze642(log640)
                assert timed["start"]["peerSeenBeforeStart"] is True, timed
                assert timed["start"]["sends"] == 1 and timed["start"]["retries"] == 0, timed
            elif NEXT641:
                from timing641 import analyze641
                timed = analyze641(log640)
                assert timed["start"]["peerSeenBeforeStart"] is True, timed
                assert timed["start"]["sends"] == 1 and timed["start"]["retries"] == 0, timed
            else:
                from timing640 import analyze640
                timed = analyze640(log640)
            assert timed["readyMask"] == 15 and timed["afterStartControl"]["messages"] == (7 if NEXT666 else 1), timed
            assert timed["afterStartControl"]["first"][0]["kind"] == 0x5001, timed
            assert "reachable" in timed["neighbor"]["seenStates"], timed
            assert timed["eventsMs"]["firstSyn7000"] is not None, timed
        if SD_STAGE:
            assert reports[0].splitlines()[0].endswith(" / SD")
            assert all("插回" not in view and "换盘" not in view for view in fm.views)
            assert fm.files[USB_ID] == fm.marker and "41" in fm.reg
            print(f"PASS SD: {base_addr:#x}, SD retained, QH01 preserved, QH02 verified", flush=True)
        assert assess(reports[0]) == ("HOST637_TCP_DATA" if NEXT637 else "POST_AUTH_AIRPLAY_INFO_ANSWERED" if NEXT614 else "POST_AUTH_AIRPLAY_TCP_SYN_SEEN" if NEXT65 else "POST_AUTH_CARPLAY_START_SENT" if NEXT64 else "POST_AUTH_CARPLAY_AVAILABLE" if NEXT62 else "POST_AUTH_IDENT_ACCEPTED" if NEXT60 else "CSM_CERT_REQUEST" if cert_case else "CSM_IDENTIFICATION_REQUEST" if V158 else "MFI_AUTH_ACCEPTED" if MFI else "IDENT_ACCEPTED_AUTH_REQUEST" if IDENT else "CSM_IDENTIFICATION_REQUEST" if CSM else "IAP2_SYNC_ONLY" if ISYN else "CARKIT_TLS_ONLY" if KTLS else "CARKIT_PORT_ONLY" if KIT else "PAIR_TLS12_ONLY"), assess(reports[0])
        if KIT:
            log=reports[0]
            if NEXT637:
                ncm_blocks = 7 if NEXT660 else (8 if NEXT647 else 7) if NEXT64X else 6
                for token in (f"ncmUif={NCM_UIF}","lwMac=1","lwSyn7000=1","lwAccepted=1",f"lwBytes={len(DATA637)}", "lwClosed=1","lwErrors=0",f"lwRxBlocks={ncm_blocks}","lwErr=0","lwPhoneSeen=1",f"lwNsSent={int(not NEXT660)}",f"lwNaMatch={int(not NEXT660)}"):
                    assert token in log.split(), token
                assert "GET /info" not in log and "021122334488" not in log.lower().replace(":","")
                assert assess(log.replace("lwErr=0","lwErr=5")) == "POST_AUTH_NCM_ERROR"
                assert assess(log.replace("lwSyn7000=1","lwSyn7000=0")) == "POST_AUTH_NCM_INCOMPLETE"
            if NEXT617 and not NEXT637:
                iface = NCM_DATA_IF
                for token in (
                    f"selectedMode={MODE617}", f"ncmMode={MODE617}", f"ncmUif={NCM_UIF}",
                    f"ncmCtrlIf={iface-1}", f"ncmDataIf={iface}", "ncmMacRead=1",
                    f"ncmMacCtrlIf={MAC_SOURCE}", "ncmIdMatch=0", "ncmStage=6",
                    f"ncmRestore={0 if NEXT629 else 1 if NEXT628 else int(iface == 5)}", "ncmRtspInfo=1",
                ):
                    assert token in log.split(), token
                assert "021122334466" not in log.lower().replace(":", "").replace("-", "")
                if NEXT619:
                    assert "mac2State=4 mac4State=4 macRelation=2" in log
                    assert "021122334488" not in log.lower().replace(":", "").replace("-", "")
                assert ("IPv6 reply matching." if NEXT621 else "MAC comparison:" if NEXT619 else "UIF A/B:" if NEXT618 else "NCM A/B:") in log and "No media session." in log
            if CAPS:
                if V158:
                    assert "controlVer=1 offered=1" in log
                    assert ("kind=2 request=1" if cert_case else "kind=1 request=0") in log
                    assert "idResult=0 sent=0 tx=0" in log and "powerCheck=0" in log
                    assert not fm._dll_runner.server.service.id_writes
                    assert assess(log.replace("idResult=0 sent=0","idResult=0 sent=1"))=="IDENT_INCOMPLETE"
                elif POWER: assert "powerCheck=1" in log
                assert "cancel=0 cancelIO=0 rejectedSent=0" in log and "authResult=" not in log
            if INIT:
                assert ("modeReply=3,3,3,0" if alt_mode else "modeReply=4,4,3,4") in log
                if POST:
                    assert ("nextModeReply=6,3,3,0" if alt_mode else "nextModeReply=6,4,3,4") in log
                assert "transition=1 requestCode=1 reply=0" in log
            assert "32123" not in log and "com.apple.carkit.service" not in log and "SECRET" not in log
            invalid=log.replace("kitResult=1","kitResult=2").replace("kitSSL=2","kitSSL=0")
            if KTLS:
                assert assess(invalid)=="SERVICE_INCOMPLETE"
                assert assess(log.replace("kitSSL=2","kitSSL=1"))=="SERVICE_INCOMPLETE"
                assert assess(log.replace("svcResult=1","svcResult=6"))=="SERVICE_KEY"
                for field in ("peer=1","connected=1","version=771","tlsClosed=1","closed=1"):
                    assert assess(log.replace(field,field[:-1]+"0")) not in ("CARKIT_TLS_ONLY","IAP2_SYNC_ONLY","CSM_IDENTIFICATION_REQUEST","CSM_CERT_REQUEST","IDENT_ACCEPTED_AUTH_REQUEST"),field
                if ISYN:
                    if IDENT and not V158 and not V1AUTH:
                        if DESC:
                            want_tx = 178 if POWER else 182 if CAPS else 176 if MFI else 172
                            assert f"tx={want_tx} " in log
                            assert assess(log.replace(f"tx={want_tx} ","tx=161 "))=="IDENT_INCOMPLETE"
                        assert assess(log.replace("idResult=1","idResult=6"))=="IDENT_TIMEOUT"
                        assert assess(log.replace("idResult=1 sent=1","idResult=1 sent=0"))=="IDENT_INCOMPLETE"
                        assert assess(log.replace("follow=1","follow=0"))=="IDENT_INCOMPLETE"
                    if V1AUTH and not NEXT60:
                        assert "authResult=1" in log and "challenge=32" in log and "signature=64" in log
                        assert assess(log.replace("authResult=1","authResult=2"))=="MFI_AUTH_REJECTED"
                        assert assess(log.replace("signature=64","signature=63"))=="MFI_AUTH_INCOMPLETE"
                        assert assess(log.replace("turns=2","turns=1"))=="MFI_AUTH_INCOMPLETE"
                        assert assess(log.replace("controlVer=1","controlVer=2"))=="V1AUTH_SYNC_INCOMPLETE"
                    if NEXT60:
                        assert "postIdResult=1" in log and "postIdKind=7426" in log
                        assert assess(log.replace("authResult=1","authResult=2"))=="MFI_AUTH_REJECTED"
                        assert assess(log.replace("postIdResult=1","postIdResult=2"))=="POST_AUTH_IDENT_REJECTED"
                        assert assess(log.replace("postIdKind=7426","postIdKind=7427"))=="POST_AUTH_INCOMPLETE"
                        assert assess(log.replace("controlVer=1","controlVer=2"))=="POST_AUTH_SYNC_INCOMPLETE"
                    if NEXT64:
                        # A zero start with nonzero lwIP counters contradicts a completed flow.
                        expected = "POST_AUTH_NCM_INCOMPLETE" if NEXT637 else "POST_AUTH_CARPLAY_AVAILABLE"
                        assert assess(log.replace("startResult=1","startResult=0")) == expected
                        failed = log.replace("startResult=1","startResult=2")
                        if NEXT666:
                            # A changed summary alone contradicts the successful S66 row.
                            assert assess(failed) == "POST_AUTH_NCM_INCOMPLETE"
                            row666 = next(x for x in log.splitlines() if x.startswith("S66 "))
                            assert row666.endswith(" 1 0")
                            failed = failed.replace(row666, row666[:-1]+"4").replace("startIO=0", "startIO=4")
                            assert assess(log.replace("trace666Lost=0", "trace666Lost=1")) == "POST_AUTH_NCM_INCOMPLETE"
                        if NEXT668:
                            row668 = next(x for x in log.splitlines() if x.startswith("A68 "))
                            assert " rc=0 " in row668
                            failed = failed.replace(row668, row668.replace(" rc=0 ", " rc=4 "))
                        assert assess(failed) == "POST_AUTH_START_FAILED"
                    if CSM and not V1AUTH:
                        timeout = log.replace("cmResult=1","cmResult=3")
                        if V158:
                            timeout = timeout.replace("kind=2 request=1","kind=0 request=0").replace("kind=1 request=0","kind=0 request=0")
                        assert assess(timeout)=="CSM_TIMEOUT",assess(timeout)
                        for change in ("kind=0","length=7","frames=0","repeat=2"):
                            key=change.split("=")[0]
                            line=next(x for x in log.splitlines() if x.startswith("cmResult="))
                            field=next(x for x in line.split() if x.startswith(key+"="))
                            assert assess(log.replace(line,line.replace(field,change)))=="CSM_INCOMPLETE",key
                    assert assess(log.replace("synResult=1","synResult=3"))=="SYNC_TIMEOUT"
                    for field in ("sent=1","valid=1","ack=1","window=4","limit=4096"):
                        assert assess(log.replace(" "+field," "+field.split("=")[0]+"=0"))=="SYNC_INCOMPLETE",field
            else:
                assert assess(invalid)=="INVALID_SERVICE"
            assert assess(log.replace("kitSent=1","kitSent=0"))=="KIT_INCOMPLETE"
            assert assess(log.replace("restore=1","restore=0"))=="CLEANUP"
            assert assess(log+log)=="INCOMPLETE"
        assert "attempts=3 pending=2 locked=0" in reports[0]
        assert ("TCP 已收到数据" if NEXT637 else "已响应 RTSP /info，尚未投屏" if NEXT617 else "已响应 RTSP /info，尚未配对" if NEXT614 else "已收到 AirPlay TCP SYN，尚未握手" if NEXT65 else "已发送 CarPlayStartSession，尚未建立 AirPlay" if NEXT64 else "v1 认证与识别通过，收到 CarPlay 可用性" if NEXT60 else "v1 MFi 认证通过" if V1AUTH else "收到证书请求，未回复" if cert_case else "收到识别请求，未回复" if V158 else "设备识别与 MFi 认证通过" if MFI else "识别已接受，收到认证请求" if IDENT else "收到识别请求，未回复" if CSM else "收到 iAP2 同步应答，已发确认" if ISYN else "CarKit 加密连接验证通过" if KTLS else "CarKit 返回有效端口，未连接" if KIT else "配对与 TLS 1.2 加密查询通过，密钥已清零") in msg

    print("ALL", LAUNCHER_46, "SD checks PASSED!" if SD_STAGE else "checks PASSED!")


if __name__ == "__main__":
    run_all()
