// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

import { expect, test } from "bun:test";
import { greeting, parseJob } from "../../shared/greeting.ts";

test("the greeting names the environment", () => {
  expect(greeting("dev")).toContain("dev");
  expect(greeting("dev")).not.toBe(greeting("ci"));
});

test("a job with a text is accepted", () => {
  expect(parseJob({ text: "resize the photo" })).toEqual({ text: "resize the photo" });
});

test("a job without a usable text is refused", () => {
  expect(() => parseJob(null)).toThrow();
  expect(() => parseJob({})).toThrow();
  expect(() => parseJob({ text: "" })).toThrow();
  expect(() => parseJob({ text: "x".repeat(201) })).toThrow();
});
