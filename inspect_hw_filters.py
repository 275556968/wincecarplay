"""Resolve HWProbe 1/2 filter IDs and PE inventory offline."""
from collections import Counter
from pathlib import Path
import re
import sys
from uuid import UUID

ROOT = Path(__file__).resolve().parent
HW1_DEFAULT = ROOT / 'release/HWProbe1/HW00.TXT'
HW2_DEFAULT = ROOT / 'release/HWProbe2/HW200.TXT'
GUID = r'\{[0-9a-fA-F-]{36}\}'
ENTRY = re.compile(
    r'(?:OUR_GUID_ENTRY|DEFINE_GUID|EXTERN_GUID)\s*\(\s*(\w+)\s*,\s*'
    r'((?:0[xX][\da-fA-F]+\s*,\s*){10}0[xX][\da-fA-F]+)\s*\)'
)


def registrations(text, key):
    text = text.replace('\r\n', '\n')
    section = text.split('REG ' + key + ' rc=0\n', 1)[1].split('keys=', 1)[0]
    return {UUID(g): name for g, name in re.findall(r'^  (' + GUID + r')\|([^|\n]*)\|', section, re.M)}


def sdk_names(ids):
    sdk = ROOT / '.tools/ziglang/lib/libc/include/any-windows-any'
    if not (sdk / 'uuids.h').exists():
        raise FileNotFoundError(sdk / 'uuids.h')
    re_prefix = re.compile(rb'0x(?:' + b'|'.join(f'{g.time_low:08x}'.encode() for g in ids) + rb')', re.I)
    names = {}
    for header in sorted(sdk.glob('*.h')):
        data = header.read_bytes()
        if not re_prefix.search(data):
            continue
        for symbol, numbers in ENTRY.findall(data.decode('latin1')):
            values = [int(v, 16) for v in numbers.split(',')]
            full = ''.join(f'{v:0{w}x}' for v, w in zip(values, [8, 4, 4] + [2] * 8))
            if len(full) == 32 and UUID(full) in ids:
                names.setdefault(UUID(full), set()).add(symbol)
    return names


def parse_hw2(text):
    text = text.replace('\r\n', '\n')
    spi = {}
    for m in re.finditer(r'^SPI (\d+) ([^\n]+)$', text, re.M):
        spi[int(m.group(1))] = m.group(2)

    filters = {}
    filter_parts = re.split(r'^FILTER (\d+) CLSID\\(' + GUID + r')\n', text, flags=re.M)
    for i in range(1, len(filter_parts), 3):
        idx = int(filter_parts[i])
        guid = UUID(filter_parts[i + 1])
        body = filter_parts[i + 2].split('\nFILE ', 1)[0]
        m_name = re.search(r'^Filter\\' + GUID + r' rc=0\ndefault=([^\n]*)', body, re.M)
        m_srv = re.search(r'^InprocServer32 rc=0\ndefault=([^\n]*)', body, re.M)
        filters[guid] = {
            'index': idx,
            'name': m_name.group(1) if m_name else '',
            'server': m_srv.group(1) if m_srv else '',
        }

    files = {}
    file_parts = re.split(r'^FILE ([^\n]+)\n', text, flags=re.M)
    for i in range(1, len(file_parts), 2):
        path = file_parts[i]
        body = file_parts[i + 1].split('\nEND ', 1)[0]
        m_bytes = re.search(r'^bytes=(\d+)$', body, re.M)
        m_mach = re.search(r'^machine=(\d+) timestamp=(\d+)$', body, re.M)
        m_err = re.search(r'^((?:OPEN|READ)_ERROR \d+)$', body, re.M)
        files[path] = {
            'bytes': int(m_bytes.group(1)) if m_bytes else None,
            'machine': int(m_mach.group(1)) if m_mach else None,
            'timestamp': int(m_mach.group(2)) if m_mach else None,
            'error': m_err.group(1) if m_err else None,
            'imports': re.findall(r'^IMPORT ([^\n]+)$', body, re.M),
            'exports': re.findall(r'^EXPORT ([^\n]+)$', body, re.M),
        }

    m_end = re.search(r'^(END [^\n]+)$', text, re.M)
    return {
        'spi': spi,
        'filters': filters,
        'files': files,
        'end': m_end.group(1) if m_end else '',
    }


def self_test():
    if not __debug__:
        raise RuntimeError('self-test requires assertions enabled')
    hw1_text = HW1_DEFAULT.read_text(encoding='utf-16')
    hw2_text = HW2_DEFAULT.read_text(encoding='utf-16')
    hw1_filters = registrations(hw1_text, 'Filter')
    hw1_classes = registrations(hw1_text, 'CLSID')
    hw1_sdk = sdk_names(hw1_filters)
    hw1_unknown = {g for g in hw1_filters if not (hw1_classes.get(g) or hw1_sdk.get(g))}
    assert len(hw1_filters) == 36 and len(hw1_unknown) == 11

    hw2 = parse_hw2(hw2_text)
    assert hw2['end'] == 'END filters_attempted=36 files_attempted=4', hw2['end']
    assert hw2['spi'][257] == 'TT4X0A', hw2['spi']
    assert hw2['spi'][258] == 'BSP Version: PrimaCE6EVB_Rel9.04.5.10', hw2['spi']
    assert set(hw2['filters']) == set(hw1_filters)
    assert all(info['name'] and info['server'] for info in hw2['filters'].values())
    assert {info['index'] for g, info in hw2['filters'].items() if g in hw1_unknown} == set(range(11))

    servers = Counter(info['server'].lower() for info in hw2['filters'].values())
    assert servers == Counter({'quartz.dll': 32, 'msdmo.dll': 4}), servers
    h264_hits = [
        info['name'] for info in hw2['filters'].values()
        if any(k in info['name'].lower() for k in ('264', 'avc', 'mved', 'pvr', 'powervr'))
    ]
    assert not h264_hits, h264_hits

    h264 = hw2['files'][r'\StaticStore\I9\Filters\h264decdll.dll']
    assert h264['bytes'] == 76288 and h264['machine'] == 450 and h264['timestamp'] == 1240296607
    assert h264['imports'] == ['COREDLL.dll', 'pvr_mved1.dll'], h264['imports']
    assert h264['exports'] == [
        'h264_dec_close', 'h264_dec_header', 'h264_dec_open',
        'h264_dec_process', 'h264_dec_surface_lock', 'h264_dec_surface_unlock',
    ], h264['exports']

    vo = hw2['files'][r'\StaticStore\I9\Filters\voH264Dec.dll']
    assert vo['bytes'] == 81408 and vo['machine'] == 448 and vo['timestamp'] == 1216197578
    assert vo['imports'] == ['COREDLL.dll'], vo['imports']
    assert vo['exports'] == [
        'vo', 'voH264DecGetParameter', 'voH264DecInit',
        'voH264DecProcess', 'voH264DecSetParameter', 'voH264DecUninit',
    ], vo['exports']

    for rom_dll, size in [
        (r'\Windows\pvr_mved1.dll', 411136),
        (r'\Windows\VideoProcessNew.dll', 19968),
    ]:
        info = hw2['files'][rom_dll]
        assert info['bytes'] == size and info['error'] == 'READ_ERROR 5', (rom_dll, info)

    print('PASS HW00 + HW200 cross-check')


if __name__ == '__main__':
    if '--self-test' in sys.argv[1:]:
        self_test()
        raise SystemExit(0)

    explicit = len(sys.argv) > 1
    path = Path(sys.argv[1]) if explicit else HW1_DEFAULT
    text = path.read_text(encoding='utf-16')
    filters = registrations(text, 'Filter')
    classes = registrations(text, 'CLSID')
    names = sdk_names(filters)
    hw2 = parse_hw2(HW2_DEFAULT.read_text(encoding='utf-16')) if (not explicit and HW2_DEFAULT.exists()) else None

    unknown = 0
    servers = Counter()
    for g in sorted(filters):
        hw2_info = hw2['filters'].get(g) if hw2 else None
        name = (hw2_info['name'] if hw2_info else '') or classes.get(g) or ','.join(sorted(names.get(g, [])))
        server = hw2_info['server'] if hw2_info else ''
        if server:
            servers[server.lower()] += 1
        unknown += not name
        suffix = f' [{server}]' if server else ''
        print(g, (name or 'UNKNOWN') + suffix)

    summary = f'filters {len(filters)} in CLSID {len(filters.keys() & classes.keys())} unknown {unknown}'
    if hw2:
        summary += ' ' + ' '.join(f'{k}={v}' for k, v in sorted(servers.items()))
    print(summary)
    if hw2:
        print('SPI 257:', hw2['spi'].get(257, 'MISSING'))
        print('SPI 258:', hw2['spi'].get(258, 'MISSING'))
        for fpath, info in hw2['files'].items():
            detail = info['error'] or f"imports={info['imports']} exports={len(info['exports'])}"
            print(f'FILE {fpath} bytes={info["bytes"]} {detail}')
        print(hw2['end'])
