"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("crypto");
const { B2Client, B2Error } = require("../src/b2");

const CONFIG = {
  accountId: "acct-123",
  applicationKey: "super-secret-key",
  bucketId: "bucket-456",
};

const CONTENT = Buffer.from("hello backblaze");
const SHA1 = crypto.createHash("sha1").update(CONTENT).digest("hex");

function jsonResponse(data, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => data,
    text: async () => JSON.stringify(data),
  };
}

function makeFetch({ authorizeStatus = 200, uploadUrlStatus = 200, uploadStatus = 200 } = {}) {
  const calls = [];
  let authCalls = 0;

  const fetchImpl = async (url, options = {}) => {
    calls.push({ url, options });
    if (url.includes("b2_authorize_account")) {
      authCalls += 1;
      const token = `account-token-${authCalls}`;
      return jsonResponse(
        authorizeStatus !== 200
          ? { status: authorizeStatus, code: "unauthorized" }
          : { authorizationToken: token, apiUrl: "https://api001.backblazeb2.com" },
        authorizeStatus
      );
    }
    if (url.includes("b2_get_upload_url")) {
      return jsonResponse(
        uploadUrlStatus !== 200
          ? { status: uploadUrlStatus, code: "bad_auth_token" }
          : {
              bucketId: CONFIG.bucketId,
              uploadUrl: "https://upload001.backblazeb2.com/b2api/v2/b2_upload_file/bucket-456",
              authorizationToken: `upload-token-${authCalls}`,
            },
        uploadUrlStatus
      );
    }
    return jsonResponse(
      uploadStatus !== 200
        ? { status: uploadStatus, code: "bad_request" }
        : {
            fileId: "4_z_file",
            fileName: "userfiles/abc.png",
            contentType: "image/png",
            contentLength: CONTENT.length,
          },
      uploadStatus
    );
  };

  return { fetchImpl, calls, getAuthCalls: () => authCalls };
}

test("authorizes, obtains an upload URL and uploads with correct B2 headers", async () => {
  const { fetchImpl, calls, getAuthCalls } = makeFetch();
  const client = new B2Client({ ...CONFIG, fetchImpl });

  const result = await client.uploadFile({
    content: CONTENT,
    contentType: "image/png",
    fileName: "userfiles/abc.png",
  });

  assert.equal(result.fileId, "4_z_file");
  assert.equal(result.contentLength, CONTENT.length);
  assert.equal(getAuthCalls(), 1);
  assert.equal(calls.length, 3);

  const expectedBasic = Buffer.from(`${CONFIG.accountId}:${CONFIG.applicationKey}`).toString("base64");
  assert.equal(calls[0].url, "https://api.backblazeb2.com/b2api/v2/b2_authorize_account");
  assert.equal(calls[0].options.headers.Authorization, `Basic ${expectedBasic}`);

  assert.equal(calls[1].url, "https://api001.backblazeb2.com/b2api/v2/b2_get_upload_url");
  assert.equal(calls[1].options.headers.Authorization, "account-token-1");
  assert.deepEqual(JSON.parse(calls[1].options.body), { bucketId: CONFIG.bucketId });

  assert.equal(calls[2].options.headers.Authorization, "upload-token-1");
  assert.equal(calls[2].options.headers["X-Bz-File-Name"], "userfiles%2Fabc.png");
  assert.equal(calls[2].options.headers["X-Bz-Content-Sha1"], SHA1);
  assert.equal(calls[2].options.headers["Content-Type"], "image/png");
  assert.equal(calls[2].options.headers["Content-Length"], String(CONTENT.length));
  assert.equal(calls[2].options.body.equals(CONTENT), true);
  assert.ok(calls[2].options.signal);
});

test("reuses cached account authorization across uploads", async () => {
  const { fetchImpl, getAuthCalls } = makeFetch();
  const client = new B2Client({ ...CONFIG, fetchImpl });
  const args = { content: CONTENT, contentType: "image/png", fileName: "a.png" };

  await client.uploadFile(args);
  await client.uploadFile(args);
  assert.equal(getAuthCalls(), 1);
});

test("re-authorizes once after a 401 from get_upload_url", async () => {
  const { fetchImpl, calls, getAuthCalls } = makeFetch({ uploadUrlStatus: 401 });
  const client = new B2Client({ ...CONFIG, fetchImpl });
  await assert.rejects(
    client.uploadFile({ content: CONTENT, contentType: "image/png", fileName: "a.png" }),
    (err) => err instanceof B2Error && err.status === 401
  );
  assert.equal(getAuthCalls(), 2);
  assert.equal(calls.filter((c) => c.url.includes("b2_get_upload_url")).length, 2);
});

test("B2 errors carry a sanitized logDetail without credentials or response bodies", async () => {
  const fetchImpl = async (url) => {
    if (url.includes("b2_authorize_account")) {
      return {
        ok: false,
        status: 400,
        text: async () => JSON.stringify({ code: "bad_request", message: `Rejected ${CONFIG.applicationKey}` }),
      };
    }
    throw new Error("should not be called");
  };
  const client = new B2Client({ ...CONFIG, fetchImpl });
  await assert.rejects(client.authorize(), (err) => {
    assert.ok(err instanceof B2Error);
    assert.equal(err.logDetail, "400 bad_request");
    assert.equal(err.message.includes(CONFIG.applicationKey), false);
    return true;
  });
});
