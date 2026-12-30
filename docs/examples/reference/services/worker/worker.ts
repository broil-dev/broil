// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

// The worker: finishes the jobs the API queues, and answers UDP datagrams on its host port with the same bytes.
import { RedisClient, SQL } from "bun";
import { databaseUrl, jobQueue, redisUrl } from "../../shared/config.ts";

const sql = new SQL(databaseUrl());
const redis = new RedisClient(redisUrl);

await Bun.udpSocket({
  port: 7882,
  socket: {
    data(socket, data, port, address) {
      socket.send(data, port, address);
    },
  },
});

// A job popped from the queue is finished at most once: if the update fails, the worker exits and the job stays
// undone. A product that needs every job finished moves it to a processing list first.
for (;;) {
  const item = (await redis.send("BLPOP", [jobQueue, "5"])) as [string, string] | null;
  if (!item) continue;
  await sql`update jobs set done_at = now() where id = ${Number(item[1])}`;
  console.log(`worker: finished job ${item[1]}`);
}
