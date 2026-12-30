// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

// Against the environment's deployment, through K3s's Traefik with the environment's test CA.
import { expect, test } from "bun:test";
import { setting } from "../../shared/config.ts";
import { greeting } from "../../shared/greeting.ts";

const domain = setting("REFERENCE_DOMAIN");
const tls = { ca: await Bun.file(setting("REFERENCE_CA")).text() };
const get = (url: string) => fetch(url, { tls });

test("the web page greets with the environment's name", async () => {
  const response = await get(`https://app.${domain}/`);
  expect(response.status).toBe(200);
  expect(await response.text()).toContain(greeting(setting("REFERENCE_ENV")));
});

test("the API serves the greeting that the migration created", async () => {
  const rows = (await (await get(`https://api.${domain}/greetings`)).json()) as { text: string }[];
  expect(rows.map((row) => row.text)).toContain("Hello from the migration");
});

test("the worker finishes a job sent through the API", async () => {
  const created = await fetch(`https://api.${domain}/jobs`, {
    tls,
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ text: `job ${crypto.randomUUID()}` }),
  });
  expect(created.status).toBe(202);
  const { id } = (await created.json()) as { id: number };
  let job = { done_at: null as string | null };
  for (let attempt = 0; attempt < 60 && !job.done_at; attempt++) {
    await Bun.sleep(500);
    job = await (await get(`https://api.${domain}/jobs/${id}`)).json();
  }
  expect(job.done_at).not.toBeNull();
}, 40_000);
