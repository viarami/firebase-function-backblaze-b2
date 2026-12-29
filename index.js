"use strict";

const { initializeApp, getApps } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getAppCheck } = require("firebase-admin/app-check");
const { logger } = require("firebase-functions");
const { onRequest } = require("firebase-functions/v2/https");
const { b2AccountId, b2ApplicationKey } = require("./src/config");
const { B2Client } = require("./src/b2");
const { createUploadHandler } = require("./src/upload");

if (!getApps().length) {
  initializeApp();
}

const functionOptions = {
  region: process.env.FUNCTION_REGION || "us-central1",
  memory: "512MiB",
  timeoutSeconds: 120,
  secrets: [b2AccountId, b2ApplicationKey],
};

function makeHandler(kind) {
  return createUploadHandler({
    kind,
    verifyToken: (token) => getAuth().verifyIdToken(token, true),
    verifyAppCheck: (token) => getAppCheck().verifyToken(token),
    createB2Client: (cfg) =>
      new B2Client({
        accountId: cfg.accountId,
        applicationKey: cfg.applicationKey,
        bucketId: cfg.bucketId,
      }),
    logger,
  });
}

// Uploading a file to Backblaze B2
exports.uploadFile = onRequest(functionOptions, makeHandler("file"));

// Uploading images to Backblaze B2
exports.uploadImage = onRequest({ ...functionOptions, memory: "256MiB" }, makeHandler("image"));
