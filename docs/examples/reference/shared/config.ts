// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

// Settings every service reads from its environment, so one image serves dev and ci.

export function setting(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set`);
  return value;
}

export function databaseUrl(): string {
  const password = encodeURIComponent(setting("REFERENCE_DB_PASSWORD"));
  return `postgres://reference:${password}@postgres:5432/reference`;
}

export const redisUrl = "redis://redis:6379";
export const jobQueue = "reference:jobs";
