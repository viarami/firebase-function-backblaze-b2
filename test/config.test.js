"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { loadConfig, ConfigError } = require("../src/config");

const BASE_ENV = {
  B2_ACCOUNT_ID: "acct",
  B2_APPLICATION_KEY: "app-key",
  B2_BUCKET_ID: "bucket-id",
};

test("loadConfig reads required B2 settings and defaults", () => {
  const cfg = loadConfig("image", BASE_ENV);
  assert.equal(cfg.accountId, "acct");
  assert.equal(cfg.bucketId, "bucket-id");
  assert.equal(cfg.maxBytes, 10 * 1024 * 1024);
  assert.equal(cfg.maxRequestBytes, cfg.maxBytes + 65536);
  assert.equal(cfg.allowedOrigins.size, 0);
  assert.equal(cfg.prefix, "");
  assert.equal(cfg.enforceAppCheck, false);
  assert.equal(loadConfig("file", BASE_ENV).maxBytes, 25 * 1024 * 1024);
});

test("loadConfig requires all B2 credentials", () => {
  assert.throws(() => loadConfig("file", { ...BASE_ENV, B2_APPLICATION_KEY: "" }), ConfigError);
  assert.throws(() => loadConfig("file", { ...BASE_ENV, B2_BUCKET_ID: "" }), ConfigError);
});

test("loadConfig validates limits and prefix", () => {
  assert.throws(
    () => loadConfig("file", { ...BASE_ENV, MAX_FILE_BYTES: "999999999999" }),
    ConfigError
  );
  assert.throws(
    () => loadConfig("file", { ...BASE_ENV, MAX_FILE_BYTES: "not-a-number" }),
    ConfigError
  );
  assert.equal(loadConfig("file", { ...BASE_ENV, MAX_FILE_BYTES: "4096" }).maxBytes, 4096);

  assert.equal(
    loadConfig("file", { ...BASE_ENV, B2_UPLOAD_PREFIX: "/userfiles//" }).prefix,
    "userfiles"
  );
  assert.throws(() => loadConfig("file", { ...BASE_ENV, B2_UPLOAD_PREFIX: "../etc" }), ConfigError);
});

test("loadConfig parses allowlists", () => {
  const cfg = loadConfig("file", {
    ...BASE_ENV,
    ALLOWED_ORIGINS: "https://a.example, https://b.example",
    ALLOWED_UIDS: "u1,u2",
    ENFORCE_APP_CHECK: "true",
    B2_UPLOAD_PREFIX: "uploads/2026",
  });
  assert.deepEqual([...cfg.allowedOrigins], ["https://a.example", "https://b.example"]);
  assert.deepEqual([...cfg.allowedUids], ["u1", "u2"]);
  assert.equal(cfg.enforceAppCheck, true);
  assert.equal(cfg.prefix, "uploads/2026");
});

test("index exports both HTTPS functions", () => {
  const functions = require("../index");
  assert.equal(typeof functions.uploadFile, "function");
  assert.equal(typeof functions.uploadImage, "function");
});
