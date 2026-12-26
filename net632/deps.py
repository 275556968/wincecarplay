from pathlib import Path
import hashlib,subprocess,tarfile,urllib.request
here=Path(__file__).resolve().parent
root=here.parent
out=root/'.build'
out.mkdir(exist_ok=True)
archive=out/'lwip632.tar.gz'
tag='STABLE-2_2_1_RELEASE'
if not archive.exists():
    urllib.request.urlretrieve('https://codeload.github.com/lwip-tcpip/lwip/tar.gz/refs/tags/'+tag,archive)
if hashlib.sha256(archive.read_bytes()).hexdigest()!='ce0b7461c0ad9602c376f0bf07c5eb7253b48c7bf66f011c6bf3e2a96731c539':
    raise ValueError('lwIP archive digest mismatch')
src=out/('lwip-'+tag)/'src'
if not src.exists():
    with tarfile.open(archive) as t:t.extractall(out,filter='data')
units='init def inet_chksum ip mem memp netif pbuf stats sys tcp tcp_in tcp_out timeouts udp ipv6/ethip6 ipv6/icmp6 ipv6/inet6 ipv6/ip6 ipv6/ip6_addr ipv6/nd6 ipv6/mld6'.split()
