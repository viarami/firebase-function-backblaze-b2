"use strict";

const { randomUUID } = require("crypto");
const Busboy = require("busboy");
const { loadConfig } = require("./config");

class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
  }
}

// Image types accepted by uploadImage. Content is verified against magic bytes
// so a client cannot disguise HTML/JS or another file type as an image.
const IMAGE_TYPES = {
  "image/jpeg": { ext: "jpg", matches: (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  "image/png": {
    ext: "png",
    matches: (b) =>
      b.length >= 8 &&
      b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])),
  },
  "image/gif": {
    ext: "gif",
    matches: (b) =>
      b.length >= 6 &&
      (b.subarray(0, 6).toString("ascii") === "GIF87a" ||
        b.subarray(0, 6).toString("ascii") === "GIF89a"),
  },
};

function sniffImageType(buffer) {
  for (const [mime, descriptor] of Object.entries(IMAGE_TYPES)) {
    if (descriptor.matches(buffer)) return mime;
  }
  return null;
}

// Allowlist of safe, non-executable extensions for uploadFile. Mapping the
// extension to a canonical Content-Type prevents client-controlled MIME spoofing
// (e.g. uploading active HTML/SVG on a public B2 download domain).
const ALLOWED_FILE_TYPES = {
  txt: "text/plain",
  csv: "text/csv",
  json: "application/json",
  pdf: "application/pdf",
  zip: "application/zip",
  gz: "application/gzip",
  jpg: "image/jpeg",
  jpeg: "image/jpeg",
  png: "image/png",
  gif: "image/gif",
  webp: "image/webp",
  mp3: "audio/mpeg",
  mp4: "video/mp4",
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ppt: "application/vnd.ms-powerpoint",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
};

const WEBP_MAGIC = (b) =>
  b.length >= 12 && b.subarray(0, 4).toString("ascii") === "RIFF" && b.subarray(8, 12).toString("ascii") === "WEBP";

function extractExtension(filename) {
  if (typeof filename !== "string" || !filename || filename.length > 255) return null;
  if (/[\x00-\x1f\x7f/\\]/.test(filename) || filename.includes("..")) return null;
  const dot = filename.lastIndexOf(".");
  if (dot < 0 || dot === filename.length - 1) return null;
  const ext = filename.slice(dot + 1).toLowerCase();
  return /^[a-z0-9]{1,10}$/.test(ext) ? ext : null;
}

function normalizeMime(value) {
  return String(value || "").split(";")[0].trim().toLowerCase();
}

function validateUpload(kind, { buffer, filename, mimeType }) {
  if (!buffer || buffer.length === 0) {
    throw new HttpError(400, "empty_file", "The uploaded file is empty");
  }

  const declaredMime = normalizeMime(mimeType);

  if (kind === "image") {
    const sniffed = sniffImageType(buffer);
    if (!sniffed || !IMAGE_TYPES[declaredMime] || sniffed !== declaredMime) {
      throw new HttpError(400, "invalid_image", "Only valid JPEG, PNG and GIF images are allowed");
    }
    return { buffer, ext: IMAGE_TYPES[sniffed].ext, contentType: sniffed };
  }

  const ext = extractExtension(filename);
  const contentType = ext ? ALLOWED_FILE_TYPES[ext] : undefined;
  if (!ext || !contentType) {
    throw new HttpError(400, "unsupported_file_type", "File type is not allowed");
  }
  if (declaredMime && declaredMime !== "application/octet-stream" && declaredMime !== contentType) {
    throw new HttpError(400, "file_type_mismatch", "Declared content type does not match the file");
  }
  // Verify magic bytes for image extensions in the generic endpoint too.
  if (contentType === "image/webp") {
    if (!WEBP_MAGIC(buffer)) {
      throw new HttpError(400, "file_type_mismatch", "File content does not match its extension");
    }
  } else if (IMAGE_TYPES[contentType] && !IMAGE_TYPES[contentType].matches(buffer)) {
    throw new HttpError(400, "file_type_mismatch", "File content does not match its extension");
  }
  return { buffer, ext, contentType };
}

function parseMultipart(req, maxBytes, maxFields = 5) {
  return new Promise((resolve, reject) => {
    let busboy;
    try {
      busboy = Busboy({
        headers: req.headers,
        limits: {
          fileSize: maxBytes,
          files: 1,
          fields: maxFields,
          fieldSize: 4096,
          parts: maxFields + 1,
        },
      });
    } catch {
      reject(new HttpError(400, "invalid_multipart", "Invalid multipart request"));
      return;
    }

    let settled = false;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      fn(value);
    };
    const fail = (err) => settle(reject, err);
    const done = (value) => settle(resolve, value);

    let fileSeen = false;
    let tooManyParts = false;
    let tooLarge = false;
    let streamError = false;
    let fieldCount = 0;
    let result = null;

    busboy.on("field", () => {
      fieldCount += 1;
    });
    busboy.on("filesLimit", () => {
      tooManyParts = true;
    });
    busboy.on("fieldsLimit", () => {
      fieldCount = maxFields + 1;
    });
    busboy.on("partsLimit", () => {
      tooManyParts = true;
    });
    busboy.on("error", () => {
      fail(new HttpError(400, "invalid_multipart", "Malformed multipart body"));
    });

    busboy.on("file", (fieldname, stream, info) => {
      const filename = info && typeof info === "object" ? info.filename : info;
      const mimeType = info && typeof info === "object" ? info.mimeType : "";
      if (fileSeen) {
        tooManyParts = true;
        stream.resume();
        return;
      }
      fileSeen = true;
      const chunks = [];
      let size = 0;

      stream.on("data", (chunk) => {
        size += chunk.length;
        if (size > maxBytes) {
          tooLarge = true;
          chunks.length = 0;
          return;
        }
        chunks.push(chunk);
      });
      stream.on("limit", () => {
        tooLarge = true;
        chunks.length = 0;
      });
      stream.on("error", () => {
        streamError = true;
        fail(new HttpError(400, "invalid_multipart", "Malformed file stream"));
      });
      stream.on("end", () => {
        if (!tooLarge && !streamError) {
          result = { buffer: Buffer.concat(chunks, size), filename, mimeType };
        }
        chunks.length = 0;
      });
    });

    busboy.on("close", () => {
      if (streamError) return fail(new HttpError(400, "invalid_multipart", "Malformed file stream"));
      if (tooManyParts || fieldCount > maxFields) {
        return fail(new HttpError(400, "too_many_parts", "Only one file is allowed"));
      }
      if (tooLarge) return fail(new HttpError(413, "file_too_large", "Uploaded file exceeds the size limit"));
      if (!fileSeen || !result) return fail(new HttpError(400, "missing_file", "A file is required"));
      done(result);
    });

    req.on("aborted", () => fail(new HttpError(400, "request_aborted", "Request aborted")));
    req.on("error", () => fail(new HttpError(400, "request_error", "Request failed")));
    req.pipe(busboy);
  });
}

function header(req, name) {
  if (typeof req.get === "function") return req.get(name) || "";
  const headers = req.headers || {};
  return headers[name.toLowerCase()] || "";
}

function send(res, status, code, message, headers = {}) {
  if (res.headersSent) return;
  if (typeof res.set === "function") {
    for (const [key, value] of Object.entries(headers)) res.set(key, value);
  }
  if (typeof res.status !== "function") return;
  res.status(status);
  if (status === 204) {
    if (typeof res.end === "function") res.end();
    return;
  }
  if (typeof res.json !== "function") return;
  res.json(code ? { error: message, code } : message);
}

async function verifyAuth(req, cfg, verifyToken, verifyAppCheck) {
  if (cfg.enforceAppCheck) {
    const appCheckToken = header(req, "x-firebase-appcheck");
    if (!appCheckToken || !verifyAppCheck) {
      return new HttpError(401, "app_check_required", "A Firebase App Check token is required");
    }
    try {
      await verifyAppCheck(appCheckToken);
    } catch {
      return new HttpError(401, "invalid_app_check", "Invalid Firebase App Check token");
    }
  }

  const match = /^Bearer ([A-Za-z0-9._~-]{10,4096})$/.exec(header(req, "authorization"));
  if (!match) {
    return new HttpError(401, "unauthenticated", "A Firebase Authentication Bearer token is required");
  }
  let decoded;
  try {
    decoded = await verifyToken(match[1]);
  } catch {
    return new HttpError(401, "unauthenticated", "Invalid authentication token");
  }
  if (!decoded || !decoded.uid || decoded.revoked) {
    return new HttpError(401, "unauthenticated", "Invalid authentication token");
  }
  if (cfg.allowedUids.size > 0 && !cfg.allowedUids.has(decoded.uid)) {
    return new HttpError(403, "forbidden", "This account is not allowed to upload");
  }
  return decoded;
}

function createUploadHandler({
  kind,
  verifyToken,
  verifyAppCheck,
  createB2Client,
  config,
  logger = console,
}) {
  if (kind !== "file" && kind !== "image") {
    throw new Error(`Unknown upload kind: ${kind}`);
  }

  return async (req, res) => {
    const securityHeaders = {
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'",
    };
    if (typeof res.set === "function") {
      for (const [key, value] of Object.entries(securityHeaders)) res.set(key, value);
    }

    let cfg;
    try {
      cfg = config || loadConfig(kind);
    } catch (err) {
      logger.error("Upload function is misconfigured", { reason: err.name });
      return send(res, 500, "server_error", "Upload service is not configured", securityHeaders);
    }

    const origin = header(req, "origin");
    const corsAllowed = cfg.allowedOrigins.size > 0 && origin && cfg.allowedOrigins.has(origin);
    const corsHeaders = corsAllowed
      ? { "Access-Control-Allow-Origin": origin, Vary: "Origin" }
      : {};

    if (req.method === "OPTIONS") {
      if (corsAllowed) {
        Object.assign(corsHeaders, {
          "Access-Control-Allow-Methods": "POST, OPTIONS",
          "Access-Control-Allow-Headers": "Authorization, Content-Type",
          "Access-Control-Max-Age": "3600",
        });
      }
      return send(res, 204, null, null, { ...securityHeaders, ...corsHeaders });
    }
    if (req.method !== "POST") {
      return send(res, 405, "method_not_allowed", "Use POST", {
        ...securityHeaders,
        ...corsHeaders,
        Allow: "POST, OPTIONS",
      });
    }
    if (!corsAllowed && cfg.allowedOrigins.size > 0 && origin) {
      return send(res, 403, "origin_not_allowed", "Origin is not allowed", securityHeaders);
    }

    const auth = await verifyAuth(req, cfg, verifyToken, verifyAppCheck);
    if (auth instanceof HttpError) {
      return send(res, auth.status, auth.code, auth.message, { ...securityHeaders, ...corsHeaders });
    }

    const contentType = normalizeMime(header(req, "content-type"));
    if (contentType !== "multipart/form-data") {
      return send(res, 415, "unsupported_media_type", "Expected multipart/form-data", {
        ...securityHeaders,
        ...corsHeaders,
      });
    }

    const contentLength = Number(header(req, "content-length"));
    if (Number.isFinite(contentLength) && contentLength > cfg.maxRequestBytes) {
      return send(res, 413, "payload_too_large", "Request body exceeds the size limit", {
        ...securityHeaders,
        ...corsHeaders,
      });
    }

    let parsed;
    try {
      parsed = await parseMultipart(req, cfg.maxBytes);
    } catch (err) {
      if (err instanceof HttpError) {
        return send(res, err.status, err.code, err.message, { ...securityHeaders, ...corsHeaders });
      }
      logger.error("Multipart parsing failed", { uid: auth.uid });
      return send(res, 400, "invalid_multipart", "Malformed multipart body", {
        ...securityHeaders,
        ...corsHeaders,
      });
    }

    let validated;
    try {
      validated = validateUpload(kind, parsed);
    } catch (err) {
      if (err instanceof HttpError) {
        return send(res, err.status, err.code, err.message, { ...securityHeaders, ...corsHeaders });
      }
      throw err;
    }

    const objectName = cfg.prefix
      ? `${cfg.prefix}/${randomUUID()}.${validated.ext}`
      : `${randomUUID()}.${validated.ext}`;

    try {
      const b2 = createB2Client(cfg);
      const result = await b2.uploadFile({
        content: validated.buffer,
        contentType: validated.contentType,
        fileName: objectName,
      });
      logger.info("Upload succeeded", {
        uid: auth.uid,
        fileName: result.fileName,
        bytes: validated.buffer.length,
      });
      return send(
        res,
        201,
        null,
        {
          message: kind === "image" ? "Image uploaded!" : "File uploaded!",
          fileName: result.fileName,
          fileId: result.fileId,
          contentType: validated.contentType,
          size: validated.buffer.length,
        },
        { ...securityHeaders, ...corsHeaders }
      );
    } catch (err) {
      // Never expose internal B2 errors, credentials or stack traces to clients.
      logger.error("B2 upload failed", {
        uid: auth.uid,
        fileName: objectName,
        reason: err && err.logDetail ? err.logDetail : err && err.name ? err.name : "unknown",
      });
      return send(res, 502, "upload_failed", "Upload failed. Please try again later.", {
        ...securityHeaders,
        ...corsHeaders,
      });
    }
  };
}

module.exports = {
  HttpError,
  IMAGE_TYPES,
  ALLOWED_FILE_TYPES,
  extractExtension,
  sniffImageType,
  validateUpload,
  parseMultipart,
  createUploadHandler,
};
