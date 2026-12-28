# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.
#
# QEMU Wasm from the archives that sources.py collects, which are the build
# context. The steps and flags follow ktock/qemu-wasm's Dockerfile (0ef7b4e28)
# and ktock/qemu-wasm-demo's create-images.sh (0208c86ea).
FROM emscripten/emsdk:3.1.50@sha256:b6ea0e55fdc95be36427df6df7892d5e5e27f0440cfcf442a55f784aba09a4fa AS build
ENV TARGET=/build/target
ENV CFLAGS="-O2 -matomics -mbulk-memory -DNDEBUG -sWASM_BIGINT -DWASM_BIGINT -pthread -sMALLOC=mimalloc -sASYNCIFY=1"
ENV CXXFLAGS="$CFLAGS" LDFLAGS="-L$TARGET/lib -O2" CPATH="$TARGET/include"
ENV PKG_CONFIG_PATH="$TARGET/lib/pkgconfig" EM_PKG_CONFIG_PATH="$TARGET/lib/pkgconfig"
ENV CHOST=wasm32-unknown-linux
RUN apt-get update && apt-get install -y \
        autoconf automake build-essential libglib2.0-dev libtool pkgconf ninja-build \
        python3-pip python3-venv texinfo && \
    pip3 install meson==1.5.0 && mkdir -p $TARGET/lib /src

COPY zlib-1.3.1.tar.xz libffi.tar.xz glib-2.75.0.tar.xz pixman-0.42.2.tar.gz /src/
RUN cd /src && for archive in *.tar.*; do tar xf $archive; done

WORKDIR /src/zlib-1.3.1
RUN emconfigure ./configure --prefix=$TARGET --static && make -j$(nproc) install

WORKDIR /src/libffi
RUN autoreconf -fiv && \
    LDFLAGS="$LDFLAGS -sEXPORTED_RUNTIME_METHODS='getTempRet0,setTempRet0'" \
    emconfigure ./configure --host=$CHOST --prefix=$TARGET --enable-static --disable-shared \
        --disable-dependency-tracking --disable-builddir --disable-multi-os-directory \
        --disable-raw-api --disable-structs --disable-docs && \
    emmake make -j$(nproc) install SUBDIRS=include

WORKDIR /src/pixman-0.42.2
RUN emconfigure ./configure --prefix=$TARGET --disable-shared --enable-static && \
    emmake make -C pixman -j$(nproc) install && emmake make install-pkgconfigDATA

# Emscripten has no resolver library, and GLib looks for one.
RUN printf '%s\n' '#include <netdb.h>' \
        'int res_query(const char *name, int class, int type, unsigned char *dest, int len)' \
        '{ h_errno = HOST_NOT_FOUND; return -1; }' > /src/res_query.c && \
    emcc $CFLAGS -c /src/res_query.c -fPIC -o /src/res_query.o && \
    emar rcs $TARGET/lib/libresolv.a /src/res_query.o

# Meson's checks fail on the warnings for link flags that emcc ignores.
RUN printf '%s\n' '#!/bin/bash' 'cmd="$1"; shift' \
        'exec "$cmd" "${@//-Werror=unused-command-line-argument/-Wno-error=unused-command-line-argument}"' \
        > /emcc-meson-wrap.sh && \
    printf '%s\n' '[host_machine]' "system = 'emscripten'" "cpu_family = 'wasm32'" \
        "cpu = 'wasm32'" "endian = 'little'" '[binaries]' \
        "c = ['bash', '/emcc-meson-wrap.sh', 'emcc']" \
        "cpp = ['bash', '/emcc-meson-wrap.sh', 'em++']" "ar = 'emar'" "ranlib = 'emranlib'" \
        "pkgconfig = ['pkg-config', '--static']" > /cross.meson
WORKDIR /src/glib
RUN export CFLAGS="-Wno-error=incompatible-function-pointer-types -Wincompatible-function-pointer-types -O2 -matomics -mbulk-memory -DNDEBUG -pthread -sWASM_BIGINT -sMALLOC=mimalloc -sASYNCIFY=1" && \
    export CXXFLAGS="$CFLAGS" && \
    meson setup _build --prefix=$TARGET --cross-file=/cross.meson --default-library=static \
        --buildtype=release --wrap-mode=nodownload --force-fallback-for=pcre2,gvdb \
        -Dselinux=disabled -Dxattr=false -Dlibmount=disabled -Dnls=disabled -Dtests=false \
        -Dglib_assert=false -Dglib_checks=false && \
    sed -i -E '/#define HAVE_(CLOSE_RANGE|EPOLL_CREATE|KQUEUE|POSIX_SPAWN|FALLOCATE) 1/d' _build/config.h && \
    meson install -C _build

COPY qemu-wasm.tar.xz /src/
RUN tar xf /src/qemu-wasm.tar.xz -C / && mv /qemu-wasm /qemu
WORKDIR /build
RUN npm install --no-save xterm-pty@0.10.1
RUN export EXTRA_CFLAGS="-O3 -g -Wno-error=unused-command-line-argument -matomics -mbulk-memory -DNDEBUG -DG_DISABLE_ASSERT -D_GNU_SOURCE -sLZ4=1 -sASYNCIFY=1 -pthread -sPROXY_TO_PTHREAD=1 -sFORCE_FILESYSTEM -sALLOW_TABLE_GROWTH -sTOTAL_MEMORY=2300MB -sWASM_BIGINT -sMALLOC=emmalloc --js-library=/build/node_modules/xterm-pty/emscripten-pty.js -sEXPORT_ES6=1 -sASYNCIFY_IMPORTS=ffi_call_js" && \
    emconfigure /qemu/configure --static --target-list=x86_64-softmmu --cpu=wasm32 --cross-prefix= \
        --without-default-features --enable-system --with-coroutine=fiber --enable-virtfs \
        --disable-install-blobs --disable-download --enable-fdt=internal \
        --extra-cflags="$EXTRA_CFLAGS" --extra-cxxflags="$EXTRA_CFLAGS" \
        --extra-ldflags="-sEXPORTED_RUNTIME_METHODS=getTempRet0,setTempRet0,addFunction,removeFunction,TTY,FS" && \
    emmake make -j$(nproc) qemu-system-x86_64
RUN mkdir /out && cp qemu-system-x86_64 /out/out.js && \
    cp qemu-system-x86_64.wasm qemu-system-x86_64.worker.js /out/ && \
    cd /qemu/pc-bios && cp bios-256k.bin vgabios-stdvga.bin kvmvapic.bin linuxboot_dma.bin pvh.bin /out/
# The texts that stage.py publishes with the binaries.
RUN keep() { mkdir -p /out/licenses/$1; cp "$2" /out/licenses/$1/$3; } && \
    keep qemu /qemu/LICENSE LICENSE.txt && keep qemu /qemu/COPYING GPL-2.0.txt && \
    keep qemu /qemu/COPYING.LIB LGPL-2.1.txt && keep qemu /qemu/subprojects/dtc/README.license libfdt.txt && \
    keep qemu /qemu/subprojects/dtc/BSD-2-Clause libfdt-BSD-2-Clause.txt && \
    keep qemu /qemu/subprojects/keycodemapdb/LICENSE.BSD keycodemapdb.txt && \
    keep seabios /qemu/roms/seabios/COPYING.LESSER LGPL-3.0.txt && \
    keep seabios /qemu/roms/seabios/COPYING GPL-3.0.txt && \
    keep glib /src/glib/COPYING LGPL-2.1.txt && \
    keep pcre2 /src/glib/subprojects/pcre2-10.40/LICENCE LICENSE.txt && \
    keep pixman /src/pixman-0.42.2/COPYING LICENSE.txt && keep zlib /src/zlib-1.3.1/LICENSE LICENSE.txt && \
    keep libffi /src/libffi/LICENSE LICENSE.txt && cd /emsdk/upstream/emscripten && \
    keep emscripten LICENSE LICENSE.txt && keep emscripten system/lib/libc/musl/COPYRIGHT musl.txt && \
    keep emscripten system/lib/compiler-rt/LICENSE.TXT compiler-rt.txt

FROM scratch
COPY --from=build /out/ /
