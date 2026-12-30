// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

// The API: greetings from PostgreSQL, and jobs that it stores and queues in Redis for the worker.
import { RedisClient, SQL } from "bun";
import { databaseUrl, jobQueue, redisUrl } from "../../shared/config.ts";
import { parseJob } from "../../shared/greeting.ts";

const sql = new SQL(databaseUrl());
const redis = new RedisClient(redisUrl);

Bun.serve({
  port: 8080,
  async fetch(request) {
    const { pathname } = new URL(request.url);
    if (pathname === "/healthz") return new Response("ok");
    if (pathname === "/greetings" && request.method === "GET") {
      return Response.json(await sql`select id, text from greetings order by id`);
    }
    if (pathname === "/jobs" && request.method === "POST") {
      let job;
      try {
        job = parseJob(await request.json());
      } catch (error) {
        return Response.json({ error: String(error) }, { status: 400 });
      }
      const [row] = await sql`insert into jobs (text) values (${job.text}) returning id`;
      await redis.send("RPUSH", [jobQueue, String(row.id)]);
      return Response.json({ id: row.id }, { status: 202 });
    }
    const match = pathname.match(/^\/jobs\/(\d+)$/);
    if (match && request.method === "GET") {
      const [row] = await sql`select id, text, done_at from jobs where id = ${Number(match[1])}`;
      return row ? Response.json(row) : Response.json({ error: "no such job" }, { status: 404 });
    }
    return Response.json({ error: "not found" }, { status: 404 });
  },
});
