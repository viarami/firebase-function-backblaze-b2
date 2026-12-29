"use strict";

const crypto = require("crypto");

const AUTHORIZE_URL = "https://api.backblazeb2.com/b2api/v2/b2_authorize_account";
const AUTH_TIMEOUT_MS = 15000;
const UPLOAD_TIMEOUT_MS = 60000;
const ACCOUNT_TOKEN_TTL_MS = 23 * 60 * 60 * 1000; // B2 tokens expire after 24h

class B2Error extends Error {
  constructor(message, { status = 0, code = "b2_error", logDetail = "" } = {}) {
    super(message);
    this.name = "B2Error";
    this.status = status;
    this.code = code;
    // Contains only status/code, never response bodies or credentials.
    this.logDetail = logDetail;
  }
}

async function requestJson(url, options, timeoutMs, fetchImpl) {
  let res;
  try {
    res = await fetchImpl(url, { ...options, signal: AbortSignal.timeout(timeoutMs) });
  } catch (err) {
    throw new B2Error("B2 network request failed", { code: "b2_network_error" });
  }

  const text = await res.text().catch(() => "");
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text.slice(0, 4096));
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const code = data && typeof data.code === "string" ? data.code : "b2_http_error";
    throw new B2Error(`B2 request failed (${res.status} ${code})`, {
      status: res.status,
      code,
      logDetail: `${res.status} ${code}`,
    });
  }

  if (!data || typeof data !== "object") {
    throw new B2Error("Invalid response from B2", { code: "b2_invalid_response" });
  }
  return data;
}

class B2Client {
  constructor({ accountId, applicationKey, bucketId, fetchImpl }) {
    this.accountId = accountId;
    this.applicationKey = applicationKey;
    this.bucketId = bucketId;
    this.fetchImpl = fetchImpl || globalThis.fetch;
    this.accountAuth = null;
  }

  async authorize(force = false) {
    if (!force && this.accountAuth && this.accountAuth.expiresAt > Date.now()) {
      return this.accountAuth;
    }

    const basicAuth = Buffer.from(`${this.accountId}:${this.applicationKey}`).toString("base64");
    const data = await requestJson(
      AUTHORIZE_URL,
      { method: "GET", headers: { Authorization: `Basic ${basicAuth}` } },
      AUTH_TIMEOUT_MS,
      this.fetchImpl
    );

    if (typeof data.authorizationToken !== "string" || typeof data.apiUrl !== "string") {
      throw new B2Error("Malformed B2 authorization response", { code: "b2_invalid_response" });
    }

    this.accountAuth = {
      token: data.authorizationToken,
      apiUrl: data.apiUrl,
      expiresAt: Date.now() + ACCOUNT_TOKEN_TTL_MS,
    };
    return this.accountAuth;
  }

  async uploadFile({ content, contentType, fileName }) {
    if (!Buffer.isBuffer(content) || content.length === 0) {
      throw new B2Error("Empty upload", { code: "b2_empty_upload" });
    }

    const sha1 = crypto.createHash("sha1").update(content).digest("hex");
    let retriedAuth = false;

    for (;;) {
      const account = await this.authorize(retriedAuth);

      let uploadTarget;
      try {
        uploadTarget = await requestJson(
          `${account.apiUrl}/b2api/v2/b2_get_upload_url`,
          {
            method: "POST",
            headers: { Authorization: account.token, "Content-Type": "application/json" },
            body: JSON.stringify({ bucketId: this.bucketId }),
          },
          AUTH_TIMEOUT_MS,
          this.fetchImpl
        );
      } catch (err) {
        if (err.status === 401 && !retriedAuth) {
          retriedAuth = true;
          continue;
        }
        throw err;
      }

      if (
        typeof uploadTarget.uploadUrl !== "string" ||
        typeof uploadTarget.authorizationToken !== "string"
      ) {
        throw new B2Error("Malformed B2 upload URL response", { code: "b2_invalid_response" });
      }

      let res;
      try {
        res = await this.fetchImpl(uploadTarget.uploadUrl, {
          method: "POST",
          headers: {
            Authorization: uploadTarget.authorizationToken,
            "X-Bz-File-Name": encodeURIComponent(fileName),
            "Content-Type": contentType,
            "X-Bz-Content-Sha1": sha1,
            "Content-Length": String(content.length),
          },
          body: content,
          signal: AbortSignal.timeout(UPLOAD_TIMEOUT_MS),
        });
      } catch {
        throw new B2Error("B2 upload network request failed", { code: "b2_network_error" });
      }

      if (res.ok) {
        let result;
        try {
          result = await res.json();
        } catch {
          throw new B2Error("Invalid upload response from B2", { code: "b2_invalid_response" });
        }
        return {
          fileId: result.fileId,
          fileName: result.fileName || fileName,
          contentType: result.contentType || contentType,
          contentLength: result.contentLength,
        };
      }

      if (res.status === 401 && !retriedAuth) {
        await res.text().catch(() => "");
        retriedAuth = true;
        continue;
      }

      const errorText = await res.text().catch(() => "");
      let code = "b2_http_error";
      try {
        const parsed = JSON.parse(errorText.slice(0, 4096));
        if (parsed && typeof parsed.code === "string") code = parsed.code;
      } catch {
        // Ignore unparseable error bodies.
      }
      throw new B2Error(`B2 upload failed (${res.status} ${code})`, {
        status: res.status,
        code,
        logDetail: `${res.status} ${code}`,
      });
    }
  }
}

module.exports = { B2Client, B2Error };
