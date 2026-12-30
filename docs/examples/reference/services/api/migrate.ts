// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

// The migration, run as a one-off pod before the apps roll out. It takes the database's own lock, so a second
// migration waits for the first, and it can run again: a recreate keeps the data directories.
import { SQL } from "bun";
import { databaseUrl } from "../../shared/config.ts";

async function migrate() {
  const sql = new SQL(databaseUrl());
  try {
    await sql.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(7271)`;
      await tx`create table if not exists greetings (id serial primary key, text text not null unique)`;
      await tx`create table if not exists jobs (id serial primary key, text text not null, done_at timestamptz)`;
      await tx`insert into greetings (text) values ('Hello from the migration') on conflict (text) do nothing`;
    });
  } finally {
    await sql.close();
  }
}

// K3s's policy controller admits a new pod's address to PostgreSQL shortly after the pod starts, so a first
// attempt can be refused. The migration is one transaction that can run again: it is retried once a second for
// 60 s, each failure printed, and the last one fails the pod.
const deadline = Date.now() + 60_000;
for (let attempt = 1; ; attempt++) {
  try {
    await migrate();
    break;
  } catch (error) {
    if (Date.now() >= deadline) throw error;
    console.error(`migrate: attempt ${attempt} failed, trying again: ${error}`);
    await Bun.sleep(1000);
  }
}
console.log("migrate: the schema is current");
