// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

// On static hosts without response-header configuration, isolate only
// this directory. Do not cache or proxy any third-party resources.
self.addEventListener("activate", event => event.waitUntil(self.clients.claim()));
self.addEventListener("fetch", event => {
    const request = event.request;
    if (!request.url.startsWith(self.registration.scope)) return;
    if (request.mode !== "navigate" && request.destination !== "worker") return;
    event.respondWith((async () => {
        const response = await fetch(request);
        const headers = new Headers(response.headers);
        headers.set("Cross-Origin-Opener-Policy", "same-origin");
        headers.set("Cross-Origin-Embedder-Policy", "require-corp");
        headers.set("Cross-Origin-Resource-Policy", "same-origin");
        return new Response(response.body, {status: response.status, headers});
    })());
});
