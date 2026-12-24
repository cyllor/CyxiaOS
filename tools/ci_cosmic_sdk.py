"""Recover the diagnostic SDK cache before building the pinned checkout offline."""
import json
import tempfile
from http.client import IncompleteRead
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener

if __package__:
    from . import build_sysroot as sdk, desktop_ports as ports
else:
    import build_sysroot as sdk
    import desktop_ports as ports

LIMIT = 8 * 1024 * 1024


def packages():
    return sdk.load_manifest()['packages'] + sdk.load_manifest(sdk.XORG_MANIFEST, xorg=True)['packages']


def sources(pin):
    # Same mirrors as chromium-cosmic-compositor. Never change the manifest identity.
    url = pin['source_url']
    yield url
    yield url
    uri = urlsplit(url)
    if uri.hostname == 'musl.libc.org' and pin['name'] == 'musl':
        yield 'https://sources.buildroot.net/musl/' + Path(uri.path).name
    if uri.hostname == 'xorg.freedesktop.org' and uri.path.startswith('/archive/individual/'):
        yield 'https://www.x.org' + uri.path


def download(url):
    request = Request(ports.https_url(url), headers={'User-Agent': 'CyxiaOS-desktop-ports/1'})
    return build_opener(ports.HTTPSRedirects()).open(request, timeout=30)


def acquire(package, cache):
    pin = ports.identity(package)
    if pin['kind'] != 'sha256-archive':
        raise ports.PortError('expected a pinned SDK archive')
    directory = ports.destination(cache, package)
    url = None
    if not (directory.exists() or directory.is_symlink()):
        for candidate in sources(pin):
            with tempfile.TemporaryDirectory() as temp:
                archive = Path(temp) / 'source.archive'
                try:
                    with download(candidate) as src:
                        ports.copy_verified(src, archive, pin['pin'], LIMIT)
                except (URLError, TimeoutError, ConnectionError, IncompleteRead):
                    continue
                ports.fetch(package, cache, offline_file=archive, max_bytes=LIMIT)
                url = candidate
                break
        else:
            raise ports.PortError('SDK source unavailable: ' + pin['name'])
    checked = ports.verify(package, cache, max_bytes=LIMIT)
    return dict(package=pin['name'], url=url, sha256=checked['sha256'], bytes=checked['bytes'])


if __name__ == '__main__':
    for pkg in packages():
        print(json.dumps(acquire(pkg, ports.DEFAULT_CACHE)), flush=True)
