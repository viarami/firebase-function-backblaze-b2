"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { Readable } = require("node:stream");
const { createUploadHandler } = require("../src/upload");

const PNG = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
]);
const JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
const GIF = Buffer.from("GIF89a......");
const WEBP = Buffer.from("RIFF....WEBP....");
const HTML = Buffer.from("<html><script>alert(1)</script></html>");
const PDF = Buffer.from("%PDF-1.7\n1 0 obj\n");

function boundary(body) {
  const marker = "----unit-test-boundary";
  const parts = [];
  for (const part of body) {
    const headers = [`--${marker}`];
    if (part.filename !== undefined) {
      headers.push(
        `Content-Disposition: form-data; name="${part.name || "file"}"; filename="${part.filename}"`
      );
      headers.push(`Content-Type: ${part.mimeType || "application/octet-stream"}`);
    } else {
      headers.push(`Content-Disposition: form-data; name="${part.name}"`);
    }
    parts.push(Buffer.from(headers.join("\r\n") + "\r\n\r\n", "utf8"));
    parts.push(part.content);
    parts.push(Buffer.from("\r\n", "utf8"));
  }
  parts.push(Buffer.from(`--${marker}--\r\n`, "utf8"));
  return { buffer: Buffer.concat(parts), contentType: `multipart/form-data; boundary=${marker}` };
}

function makeRequest({ parts = [], method = "POST", headers = {} } = {}) {
  const body = boundary(parts);
  const allHeaders = {
    "content-type": body.contentType,
    "content-length": String(body.buffer.length) + (headers["content-length"] ? "" : ""),
    authorization: "Bearer valid-test-token-123456",
    ...headers,
  };
  const req = Readable.from([body.buffer]);
  req.method = method;
  req.headers = allHeaders;
  req.get = (name) => allHeaders[name.toLowerCase()] || "";
  return req;
}

function makeResponse() {
  const res = {
    statusCode: 200,
    headers: {},
    body: undefined,
    headersSent: false,
    set(key, value) {
      this.headers[key.toLowerCase()] = value;
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.body = body;
      this.headersSent = true;
      return this;
    },
    end() {
      this.headersSent = true;
      return this;
    },
  };
  return res;
}

function makeConfig(overrides = {}) {
  return {
    accountId: "acct",
    applicationKey: "secret-app-key",
    bucketId: "bucket-1",
    maxBytes: 1024,
    maxRequestBytes: 1024 + 65536,
    allowedOrigins: new Set(),
    allowedUids: new Set(),
    prefix: "",
    enforceAppCheck: false,
    ...overrides,
  };
}

function makeUploadRecorder(error = null) {
  const calls = [];
  return {
    calls,
    createB2Client: () => ({
      uploadFile: async (args) => {
        calls.push(args);
        if (error) throw error;
        return {
          fileId: "4_z_bucket_f123",
          fileName: args.fileName,
          contentType: args.contentType,
          contentLength: args.content.length,
        };
      },
    }),
  };
}

function makeHandler(kind, { config, verifyToken, verifyAppCheck, recorder } = {}) {
  const logs = [];
  const logger = {
    info: (...args) => logs.push(["info", ...args]),
    error: (...args) => logs.push(["error", ...args]),
  };
  const handler = createUploadHandler({
    kind,
    config: config || makeConfig(),
    verifyToken: verifyToken || (async () => ({ uid: "user-1" })),
    verifyAppCheck: verifyAppCheck || (async () => ({ appId: "app-1" })),
    createB2Client: (recorder || makeUploadRecorder()).createB2Client,
    logger,
  });
  return { handler, logs };
}

async function run(handler, req) {
  const res = makeResponse();
  await handler(req, res);
  return res;
}

test("requires a valid Firebase Auth token", async () => {
  const { handler } = makeHandler("image", {
    verifyToken: async (token) => {
      if (token !== "valid-test-token-123456") throw new Error("invalid token");
      return { uid: "user-1" };
    },
  });
  const noAuth = await run(handler, makeRequest({ headers: { authorization: "" } }));
  assert.equal(noAuth.statusCode, 401);
  assert.equal(noAuth.body.code, "unauthenticated");

  const badAuth = await run(
    handler,
    makeRequest({ headers: { authorization: "Bearer invalid-token-123456" } })
  );
  assert.equal(badAuth.statusCode, 401);
});

test("enforces optional UID allowlist", async () => {
  const { handler } = makeHandler("image", {
    config: makeConfig({ allowedUids: new Set(["admin"]) }),
  });
  const res = await run(handler, makeRequest({ parts: [{ filename: "a.png", mimeType: "image/png", content: PNG }] }));
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "forbidden");
});

test("enforces optional App Check verification", async () => {
  const { handler } = makeHandler("image", {
    config: makeConfig({ enforceAppCheck: true }),
    verifyAppCheck: async (token) => {
      if (token !== "valid-app-check-token") throw new Error("invalid app check");
      return { appId: "app-1" };
    },
  });
  const missing = await run(handler, makeRequest());
  assert.equal(missing.statusCode, 401);
  assert.equal(missing.body.code, "app_check_required");

  const invalid = await run(
    handler,
    makeRequest({ headers: { "x-firebase-appcheck": "bad" } })
  );
  assert.equal(invalid.statusCode, 401);
});

test("rejects unsupported methods, content types and oversized requests", async () => {
  const { handler } = makeHandler("file");

  const options = await run(handler, makeRequest({ method: "OPTIONS" }));
  assert.equal(options.statusCode, 204);

  const get = await run(handler, makeRequest({ method: "GET" }));
  assert.equal(get.statusCode, 405);

  const json = await run(
    handler,
    makeRequest({ headers: { "content-type": "application/json" } })
  );
  assert.equal(json.statusCode, 415);

  const huge = await run(handler, makeRequest({ headers: { "content-length": "999999999" } }));
  assert.equal(huge.statusCode, 413);
});

test("uploadImage accepts a valid PNG and generates a random safe object key", async () => {
  const recorder = makeUploadRecorder();
  const { handler } = makeHandler("image", { recorder });
  const res = await run(
    handler,
    makeRequest({ parts: [{ filename: "../../evil.html", mimeType: "image/png", content: PNG }] })
  );

  assert.equal(res.statusCode, 201);
  assert.equal(res.body.message, "Image uploaded!");
  assert.equal(recorder.calls.length, 1);
  assert.match(recorder.calls[0].fileName, /^[0-9a-f-]{36}\.png$/);
  assert.equal(recorder.calls[0].contentType, "image/png");
  assert.equal(recorder.calls[0].content.equals(PNG), true);
  assert.equal(res.headers["x-content-type-options"], "nosniff");
  assert.equal(res.headers["cache-control"], "no-store");
});

test("uploadImage rejects wrong declared type and disguised content", async () => {
  const recorder = makeUploadRecorder();
  const { handler } = makeHandler("image", { recorder });

  const disguised = await run(
    handler,
    makeRequest({ parts: [{ filename: "x.png", mimeType: "image/png", content: HTML }] })
  );
  assert.equal(disguised.statusCode, 400);
  assert.equal(disguised.body.code, "invalid_image");

  const mismatch = await run(
    handler,
    makeRequest({ parts: [{ filename: "x.jpg", mimeType: "image/jpeg", content: PNG }] })
  );
  assert.equal(mismatch.statusCode, 400);

  const validJpeg = await run(
    handler,
    makeRequest({ parts: [{ filename: "x.jpg", mimeType: "image/jpeg", content: JPEG }] })
  );
  assert.equal(validJpeg.statusCode, 201);
  assert.match(recorder.calls[0].fileName, /\.jpg$/);

  const validGif = await run(
    handler,
    makeRequest({ parts: [{ filename: "x.gif", mimeType: "image/gif", content: GIF }] })
  );
  assert.equal(validGif.statusCode, 201);
  assert.equal(recorder.calls.length, 2);
});

test("rejects files exceeding the configured limit", async () => {
  const { handler } = makeHandler("image", { config: makeConfig({ maxBytes: 32, maxRequestBytes: 65568 }) });
  const big = Buffer.alloc(64, 0x41);
  const res = await run(
    handler,
    makeRequest({ parts: [{ filename: "big.png", mimeType: "image/png", content: big }] })
  );
  assert.equal(res.statusCode, 413);
  assert.equal(res.body.code, "file_too_large");
});

test("rejects missing files, multiple files and extra fields", async () => {
  const { handler } = makeHandler("file");

  const missing = await run(handler, makeRequest({ parts: [{ name: "note", content: Buffer.from("hi") }] }));
  assert.equal(missing.statusCode, 400);
  assert.equal(missing.body.code, "missing_file");

  const multiple = await run(
    handler,
    makeRequest({
      parts: [
        { filename: "a.pdf", mimeType: "application/pdf", content: PDF },
        { filename: "b.pdf", mimeType: "application/pdf", content: PDF },
      ],
    })
  );
  assert.equal(multiple.statusCode, 400);

  const tooManyFields = await run(
    handler,
    makeRequest({
      parts: [
        ...Array.from({ length: 6 }, (_, i) => ({ name: `f${i}`, content: Buffer.from("x") })),
        { filename: "a.pdf", mimeType: "application/pdf", content: PDF },
      ],
    })
  );
  assert.equal(tooManyFields.statusCode, 400);
});

test("uploadFile enforces extension allowlist and canonical content type", async () => {
  const recorder = makeUploadRecorder();
  const { handler } = makeHandler("file", { recorder });

  const ok = await run(
    handler,
    makeRequest({ parts: [{ filename: "report.PDF", mimeType: "application/pdf", content: PDF }] })
  );
  assert.equal(ok.statusCode, 201);
  assert.equal(recorder.calls[0].contentType, "application/pdf");
  assert.match(recorder.calls[0].fileName, /^[0-9a-f-]{36}\.pdf$/);

  for (const [name, content] of [
    ["payload.html", HTML],
    ["payload.svg", Buffer.from("<svg onload=alert(1)>")],
    ["payload.js", Buffer.from("alert(1)")],
    ["../../evil.html", HTML],
    ["noextension", PDF],
  ]) {
    const res = await run(
      handler,
      makeRequest({ parts: [{ filename: name, mimeType: "text/html", content }] })
    );
    assert.equal(res.statusCode, 400, `expected 400 for ${name}`);
  }

  assert.equal(recorder.calls.length, 1);
});

test("uploadFile rejects MIME spoofing and image extension with non-image bytes", async () => {
  const { handler } = makeHandler("file");

  const spoofed = await run(
    handler,
    makeRequest({ parts: [{ filename: "a.pdf", mimeType: "text/html", content: PDF }] })
  );
  assert.equal(spoofed.statusCode, 400);
  assert.equal(spoofed.body.code, "file_type_mismatch");

  const fakeImage = await run(
    handler,
    makeRequest({ parts: [{ filename: "a.png", mimeType: "image/png", content: HTML }] })
  );
  assert.equal(fakeImage.statusCode, 400);
});

test("B2 failures return a generic 502 without leaking internal details", async () => {
  const { handler, logs } = makeHandler("file", {
    recorder: makeUploadRecorder(new Error("applicationKey=secret-app-key leaked")),
  });
  const res = await run(
    handler,
    makeRequest({ parts: [{ filename: "a.pdf", mimeType: "application/pdf", content: PDF }] })
  );
  assert.equal(res.statusCode, 502);
  assert.equal(res.body.code, "upload_failed");
  assert.equal(JSON.stringify(res.body).includes("secret-app-key"), false);
  assert.equal(JSON.stringify(logs).includes("secret-app-key"), false);
});

test("CORS never uses wildcard and restricts origins", async () => {
  const { handler } = makeHandler("file", {
    config: makeConfig({ allowedOrigins: new Set(["https://example.com"]) }),
  });

  const blocked = await run(handler, makeRequest({ headers: { origin: "https://evil.com" } }));
  assert.equal(blocked.statusCode, 403);
  assert.equal(blocked.headers["access-control-allow-origin"], undefined);

  const allowedPreflight = await run(
    handler,
    makeRequest({ method: "OPTIONS", headers: { origin: "https://example.com" } })
  );
  assert.equal(allowedPreflight.statusCode, 204);
  assert.equal(allowedPreflight.headers["access-control-allow-origin"], "https://example.com");
  assert.equal(allowedPreflight.headers["access-control-allow-methods"], "POST, OPTIONS");
});

test("prefix is applied to object names", async () => {
  const recorder = makeUploadRecorder();
  const { handler } = makeHandler("image", { config: makeConfig({ prefix: "userfiles" }), recorder });
  const res = await run(
    handler,
    makeRequest({ parts: [{ filename: "a.png", mimeType: "image/png", content: PNG }] })
  );
  assert.equal(res.statusCode, 201);
  assert.match(recorder.calls[0].fileName, /^userfiles\/[0-9a-f-]{36}\.png$/);
});

test("direct validators handle WEBP and extension sanitization", async () => {
  const { validateUpload, extractExtension } = require("../src/upload");
  assert.equal(extractExtension("a/b/c.pdf"), null);
  assert.equal(extractExtension("..pdf"), null);
  assert.equal(extractExtension("file.PDF"), "pdf");
  assert.equal(validateUpload("file", { buffer: WEBP, filename: "a.webp", mimeType: "image/webp" }).ext, "webp");
});
