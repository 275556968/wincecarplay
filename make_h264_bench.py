"""Extract a clean 800x480 Annex-B H.264 stream (H264FULL.264) for CEProbe 3.7."""
import subprocess as sp
from pathlib import Path
from imageio_ffmpeg import get_ffmpeg_exe

ROOT = Path(__file__).resolve().parent
SRC_MP4 = ROOT / "release" / "CEVIDEO" / "H264FULL.MP4"
DST_264 = ROOT / "release" / "CEVIDEO" / "H264FULL.264"
MAX_STREAM_BYTES = 524288


def split_annexb_nals(data: bytes) -> list[bytes]:
    """Return raw NAL payloads (without start codes) in stream order."""
    n = len(data)
    starts: list[tuple[int, int]] = []
    i = 0
    while i < n - 3:
        if data[i] == 0 and data[i + 1] == 0:
            if data[i + 2] == 1:
                starts.append((i, 3))
                i += 3
                continue
            if i + 3 < n and data[i + 2] == 0 and data[i + 3] == 1:
                starts.append((i, 4))
                i += 4
                continue
        i += 1
    nals: list[bytes] = []
    for idx, (pos, sc_len) in enumerate(starts):
        end = starts[idx + 1][0] if idx + 1 < len(starts) else n
        payload = data[pos + sc_len:end]
        if payload:
            nals.append(payload)
    return nals


def generate_annexb(src: Path = SRC_MP4, dst: Path = DST_264) -> Path:
    ff = get_ffmpeg_exe()
    proc = sp.run(
        [ff, "-loglevel", "error", "-i", str(src), "-c:v", "copy",
         "-bsf:v", "h264_mp4toannexb", "-f", "h264", "pipe:1"],
        capture_output=True,
        check=True,
    )
    nals = split_annexb_nals(proc.stdout)
    # Drop SEI (type 6) so h264_dec_header sees SPS (type 7) at byte 0.
    filtered = [nal for nal in nals if (nal[0] & 0x1F) != 6]
    assert len(filtered) >= 3, f"Too few NALUs: {len(filtered)}"
    assert (filtered[0][0] & 0x1F) == 7, f"NAL #0 type={filtered[0][0] & 0x1F}, expected SPS(7)"
    assert (filtered[1][0] & 0x1F) == 8, f"NAL #1 type={filtered[1][0] & 0x1F}, expected PPS(8)"
    assert (filtered[2][0] & 0x1F) == 5, f"NAL #2 type={filtered[2][0] & 0x1F}, expected IDR(5)"

    vcl_count = sum(1 for nal in filtered if (nal[0] & 0x1F) in (1, 5))
    assert vcl_count == 250, f"Expected 250 VCL slice NALs, got {vcl_count}"

    out = bytearray()
    for nal in filtered:
        out.extend(b"\x00\x00\x00\x01")
        out.extend(nal)

    assert 0 < len(out) < MAX_STREAM_BYTES, f"Stream size {len(out)} out of bounds"
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(bytes(out))

    # Verify with ffmpeg decode (rawvideo check: 800 * 480 * 3 // 2 = 576000 bytes/frame * 250)
    verify = sp.run(
        [ff, "-loglevel", "error", "-f", "h264", "-i", str(dst),
         "-f", "rawvideo", "-pix_fmt", "yuv420p", "pipe:1"],
        capture_output=True,
        check=True,
    )
    expected_yuv_bytes = 250 * (800 * 480 * 3 // 2)
    assert len(verify.stdout) == expected_yuv_bytes, (
        f"Decoded YUV bytes {len(verify.stdout)} != {expected_yuv_bytes}"
    )
    print(f"H264FULL.264 generated: {len(out)} bytes, {len(filtered)} NALs, {vcl_count} VCL frames verified (800x480)")
    return dst


if __name__ == "__main__":
    generate_annexb()
