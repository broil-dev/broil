// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

// The text the web page shows and the job body the API accepts, used by more than one service.

export function greeting(environment: string): string {
  return `Hello from the ${environment} environment`;
}

export function parseJob(body: unknown): { text: string } {
  if (typeof body !== "object" || body === null) throw new Error("a job is a JSON object");
  const text = (body as { text?: unknown }).text;
  if (typeof text !== "string" || text.length === 0 || text.length > 200) {
    throw new Error("a job has a text of 1 to 200 characters");
  }
  return { text };
}
