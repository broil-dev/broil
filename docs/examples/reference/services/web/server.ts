// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

// The web app: one page that greets with the environment's name.
import { setting } from "../../shared/config.ts";
import { greeting } from "../../shared/greeting.ts";

const template = await Bun.file(new URL("./public/index.html", import.meta.url)).text();
const page = template.replace("{{greeting}}", greeting(setting("REFERENCE_ENV")));

Bun.serve({
  port: 8080,
  fetch(request) {
    if (new URL(request.url).pathname === "/healthz") return new Response("ok");
    return new Response(page, { headers: { "content-type": "text/html; charset=utf-8" } });
  },
});
