"use strict";

const { defineSecret } = require("firebase-functions/params");

// Declared as secrets so the Firebase CLI binds them from Secret Manager at
// deploy time (and injects them into process.env for the function runtime).
const b2AccountId = defineSecret("B2_ACCOUNT_ID");
const b2ApplicationKey = defineSecret("B2_APPLICATION_KEY");

const DEFAULT_MAX_IMAGE_BYTES = 10 * 1024 * 1024; // 10 MiB
const DEFAULT_MAX_FILE_BYTES = 25 * 1024 * 1024; // 25 MiB
const MULTIPART_OVERHEAD_BYTES = 64 * 1024; // boundary + headers allowance
const MAX_CONFIGURED_BYTES = 100 * 1024 * 1024; // 100 MiB hard ceiling

class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = "ConfigError";
  }
}

function parseBytes(value, fallback, name) {
  if (value === undefined || value === "") return fallback;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1024 || parsed > MAX_CONFIGURED_BYTES) {
    throw new ConfigError(`${name} must be an integer between 1024 and ${MAX_CONFIGURED_BYTES}`);
  }
  return parsed;
}

function parseList(value) {
  return String(value || "")
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function sanitizePrefix(value) {
  const prefix = String(value || "").trim().replace(/^\/+|\/+$/g, "");
  if (!prefix) return "";
  if (!/^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(prefix) || prefix.includes("..")) {
    throw new ConfigError("B2_UPLOAD_PREFIX may only contain letters, digits, '_', '-' and '/'");
  }
  return prefix;
}

function loadConfig(kind, env = process.env) {
  const accountId = String(env.B2_ACCOUNT_ID || "").trim();
  const applicationKey = String(env.B2_APPLICATION_KEY || "").trim();
  const bucketId = String(env.B2_BUCKET_ID || "").trim();

  if (!accountId || !applicationKey || !bucketId) {
    throw new ConfigError(
      "B2_ACCOUNT_ID, B2_APPLICATION_KEY and B2_BUCKET_ID must be configured"
    );
  }

  const maxBytes =
    kind === "image"
      ? parseBytes(env.MAX_IMAGE_BYTES, DEFAULT_MAX_IMAGE_BYTES, "MAX_IMAGE_BYTES")
      : parseBytes(env.MAX_FILE_BYTES, DEFAULT_MAX_FILE_BYTES, "MAX_FILE_BYTES");

  return {
    accountId,
    applicationKey,
    bucketId,
    maxBytes,
    maxRequestBytes: maxBytes + MULTIPART_OVERHEAD_BYTES,
    allowedOrigins: new Set(parseList(env.ALLOWED_ORIGINS)),
    allowedUids: new Set(parseList(env.ALLOWED_UIDS)),
    prefix: sanitizePrefix(env.B2_UPLOAD_PREFIX),
    enforceAppCheck: String(env.ENFORCE_APP_CHECK || "").toLowerCase() === "true",
  };
}

module.exports = {
  b2AccountId,
  b2ApplicationKey,
  ConfigError,
  loadConfig,
};
