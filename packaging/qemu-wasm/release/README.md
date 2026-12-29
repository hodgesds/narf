# A public copy of the browser demo

`build.py` stages a site for local use. A copy that others can download also
needs the license notices and the source of its binaries. These files build
everything from pinned source and put both beside the demo.

| File | What it does |
|---|---|
| `sources.py` | Downloads the pinned third-party sources and repacks them. The builds use these archives, and the site offers the same ones. |
| `Dockerfile` | Builds QEMU Wasm with GLib, PCRE2, pixman, zlib and libffi. |
| `busybox.sh` | Builds the guest's static BusyBox with musl. |
| `stage.py` | Adds notices, the kernel's source with its crates, and compressed copies, among them a Brotli kernel that is two fifths smaller. Puts all but the page and the service worker in a directory named after its contents. |
| `page.py` | Carries the page of another copy, with its images, over to a public copy. |
| `narf.caddy` | Serves the result at `/narf` with Caddy. |
| `check.py` | Checks a running server: redirect, security headers, types, compression and caching. |

The `browser-demo` workflow runs them, boots the site behind Caddy at `/narf`
in Chromium, Firefox and WebKit, and keeps it as the artifact
`narf-browser-demo`. It publishes nothing.

The QEMU build is reproducible: its three files are bit for bit the ones that
`build.py` downloads, and `build.py` checks that. So the sources here are also
the source of the downloaded emulator.

## Build it by hand

This takes the tools that the main README names, and also Docker, Meson 1.5,
`musl-tools`, `linux-libc-dev` and `brotli`. Run it at the repository root, with
the kernel built as described there. Build that one without `musl-gcc` on the
`PATH`, or it embeds more test programs, among them another BusyBox.

```sh
cd packaging/qemu-wasm/release
./sources.py ../../../target/demo-sources
mkdir -p ../../../target/demo-busybox
./busybox.sh ../../../target/demo-sources ../../../target/demo-busybox
docker build --output type=local,dest=../../../target/demo-qemu --file Dockerfile ../../../target/demo-sources
cd ../../..
python3 packaging/qemu-wasm/build.py --kernel target/x86_64-unknown-none/release/narf-frame \
    --busybox target/demo-busybox/busybox --qemu target/demo-qemu
python3 packaging/qemu-wasm/release/stage.py --site target/qemu-wasm --sources target/demo-sources \
    --qemu target/demo-qemu --busybox target/demo-busybox --work target/demo-work --output target/narf-demo
```

The kernel's source is taken from the commit that is checked out, so commit
first and build the kernel from the same commit. To build the kernel from the
archive that the site offers, pass its `vendor-config.toml` to Cargo with
`--config`.

## Serve it with Caddy

Unpack `narf-demo.tar` in `/var/www`, copy `narf.caddy` to `/etc/caddy`, and add
one line to the site's block in the `Caddyfile`:

```
example.org {
	import narf.caddy
	# the rest of the site
}
```

Then reload Caddy and run `check.py https://example.org/narf`.

`narf.caddy` lets the page run and load nothing but its own files, and no other
site can show it in a frame. A page that you change must keep its scripts and
images beside it.

An update is unpacked over the old copy. The page is checked for changes on
each visit and names the directory with the new files, so no cache has to be
cleared. Directories of older builds can be removed after a day or so.

## Behind Cloudflare

Cloudflare's proxy passes the headers on. Set the zone's encryption mode to **Full
(strict)**. With **Flexible**, Caddy's redirect to HTTPS never ends.

`check.py https://example.org/narf --connect 127.0.0.1` checks Caddy by itself on
the server, and the same without `--connect` the whole way.

Cloudflare caches only the `.js`, `.css` and `.bin` files by default, and its
default browser lifetime of four hours replaces shorter ones. A cache rule for
the path covers the rest:

- **Expression:** `starts_with(http.request.uri.path, "/narf/")`
- **Cache eligibility:** eligible for cache
- **Edge TTL:** use the cache-control header if present
- **Browser TTL:** respect origin

`narf.caddy` sends `no-transform`, so that Cloudflare does not add its scripts to
the page. Cloudflare's terms for plans below Enterprise let it limit sites that
serve mostly large files through its cache.
