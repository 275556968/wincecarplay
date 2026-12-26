"""Build standalone read-only CEProbe 6.31 UsbCdcDriver.dll inspector."""
from build import build


def build_cdc31():
    build("IPCDC31", src="probe/cdcchk31.c")


if __name__ == "__main__":
    build_cdc31()
