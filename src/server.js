import "dotenv/config";
import { createHash, randomBytes, scrypt as callbackScrypt, timingSafeEqual } from "node:crypto";
import cors from "cors";
import express from "express";
import { promisify } from "node:util";
import pool, { initializeDatabase } from "./db.js";

const app = express();
const scrypt = promisify(callbackScrypt);
let databaseInitialization;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const SESSION_COOKIE = "la_grace_session";
const secureCookie = process.env.NODE_ENV === "production";
const allowedOrigins = new Set([process.env.FRONTEND_ORIGIN || "http://localhost:5173"]);
if (process.env.NODE_ENV !== "production") {
  allowedOrigins.add("http://localhost:5173");
  allowedOrigins.add("http://127.0.0.1:5173");
}

app.use(
  cors({
    origin(origin, callback) {
      callback(null, !origin ? false : allowedOrigins.has(origin));
    },
    credentials: true,
  }),
);
app.use(express.json({ limit: "20kb" }));

function getSessionToken(request) {
  const cookie = request.headers.cookie
    ?.split(";")
    .map((part) => part.trim())
    .find((part) => part.startsWith(`${SESSION_COOKIE}=`));
  const token = cookie?.slice(SESSION_COOKIE.length + 1);
  return token && /^[a-f0-9]{64}$/.test(token) ? token : null;
}

function hashSessionToken(token) {
  return createHash("sha256").update(token).digest("hex");
}

function setSessionCookie(response, token) {
  response.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_MS / 1000}${secureCookie ? "; Secure" : ""}`,
  );
}

function clearSessionCookie(response) {
  response.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureCookie ? "; Secure" : ""}`,
  );
}

async function findSessionUser(request) {
  const token = getSessionToken(request);
  if (!token) return null;
  const result = await pool.query(
    `SELECT u.user_id, u.full_name, u.email, u.role
     FROM auth_sessions s
     JOIN users u ON u.user_id = s.user_id
     WHERE s.token_hash = $1 AND s.expires_at > NOW()`,
    [hashSessionToken(token)],
  );
  return result.rows[0] || null;
}

async function requireOwner(request, response, next) {
  try {
    const user = await findSessionUser(request);
    if (!user) return response.status(401).json({ error: "Please sign in to continue." });
    if (user.role !== "owner") {
      return response.status(403).json({ error: "Owner access is required." });
    }
    request.user = user;
    next();
  } catch (error) {
    console.error("Could not verify session:", error);
    response.status(500).json({ error: "Could not verify your session." });
  }
}

async function issueSession(queryable, userId) {
  const token = randomBytes(32).toString("hex");
  await queryable.query(
    "INSERT INTO auth_sessions (user_id, token_hash, expires_at) VALUES ($1, $2, $3)",
    [userId, hashSessionToken(token), new Date(Date.now() + SESSION_TTL_MS)],
  );
  return token;
}

function validateApartment(body) {
  const errors = [];
  const apartmentId = Number(body.apartment_id);
  const apartmentRooms = Number(body.apartment_rooms);
  const floor = Number(body.floor);
  const apartmentName =
    typeof body.apartment_name === "string" ? body.apartment_name.trim() : "";

  if (!Number.isInteger(apartmentId) || apartmentId < 1) {
    errors.push("Apartment ID must be a positive whole number.");
  }
  if (!apartmentName || apartmentName.length > 120) {
    errors.push("Apartment name is required and must be 120 characters or fewer.");
  }
  if (!Number.isInteger(apartmentRooms) || apartmentRooms < 1) {
    errors.push("Number of rooms must be a positive whole number.");
  }
  if (!Number.isInteger(floor) || floor < 0) {
    errors.push("Floor must be a whole number greater than or equal to zero.");
  }
  if (!["Furnished", "Unfurnished"].includes(body.type)) {
    errors.push("Type must be Furnished or Unfurnished.");
  }

  if (errors.length) return { errors };
  return {
    value: {
      apartment_id: apartmentId,
      apartment_name: apartmentName,
      apartment_rooms: apartmentRooms,
      type: body.type,
      floor,
    },
  };
}

function handleDatabaseError(error, response) {
  if (error.code === "23505") {
    response.status(409).json({ error: "An apartment with this ID already exists." });
    return;
  }
  if (error.code === "23514" || error.code === "23502" || error.code === "22P02") {
    response.status(400).json({ error: "Apartment details are invalid." });
    return;
  }
  console.error("Database request failed:", error);
  response.status(500).json({ error: "A database error occurred." });
}

app.get("/api/health", (_request, response) => {
  response.json({ status: "ok" });
});

app.get("/api/auth/me", async (request, response) => {
  try {
    response.json({ user: await findSessionUser(request) });
  } catch (error) {
    console.error("Could not load signed-in user:", error);
    response.status(500).json({ error: "Could not check your sign-in status." });
  }
});

app.post("/api/auth/signup", async (request, response) => {
  const fullName = typeof request.body?.fullName === "string" ? request.body.fullName.trim() : "";
  const email = typeof request.body?.email === "string" ? request.body.email.trim().toLowerCase() : "";
  const password = typeof request.body?.password === "string" ? request.body.password : "";

  if (!fullName || fullName.length > 100) {
    return response.status(400).json({ error: "Name is required and must be 100 characters or fewer." });
  }
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return response.status(400).json({ error: "Enter a valid email address." });
  }
  if (password.length < 8 || password.length > 128) {
    return response.status(400).json({ error: "Password must be between 8 and 128 characters." });
  }

  let client;
  let transactionStarted = false;
  try {
    const salt = randomBytes(16).toString("hex");
    const passwordHash = (await scrypt(password, salt, 64)).toString("hex");
    client = await pool.connect();
    await client.query("BEGIN");
    transactionStarted = true;
    await client.query("SELECT pg_advisory_xact_lock(190773233)");
    const ownerResult = await client.query("SELECT 1 FROM users WHERE role = 'owner' LIMIT 1");
    const role = ownerResult.rowCount ? "resident" : "owner";
    const userResult = await client.query(
      `INSERT INTO users (full_name, email, password_salt, password_hash, role)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING user_id, full_name, email, role`,
      [fullName, email, salt, passwordHash, role],
    );
    const user = userResult.rows[0];
    const token = await issueSession(client, user.user_id);
    await client.query("COMMIT");
    transactionStarted = false;
    setSessionCookie(response, token);
    response.status(201).json({ user });
  } catch (error) {
    if (client && transactionStarted) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        console.error("Could not roll back account creation:", rollbackError);
      }
    }
    if (error.code === "23505") {
      return response.status(409).json({ error: "An account with this email already exists." });
    }
    console.error("Could not create account:", error);
    response.status(500).json({ error: "Could not create your account." });
  } finally {
    if (client) client.release();
  }
});

app.post("/api/auth/login", async (request, response) => {
  const email = typeof request.body?.email === "string" ? request.body.email.trim().toLowerCase() : "";
  const password = typeof request.body?.password === "string" ? request.body.password : "";
  try {
    const result = await pool.query(
      `SELECT user_id, full_name, email, role, password_salt, password_hash
       FROM users WHERE email = $1`,
      [email],
    );
    const user = result.rows[0];
    if (!user || !password || password.length > 128) {
      return response.status(401).json({ error: "Email or password is incorrect." });
    }
    const candidateHash = (await scrypt(password, user.password_salt, 64));
    const storedHash = Buffer.from(user.password_hash, "hex");
    if (candidateHash.length !== storedHash.length || !timingSafeEqual(candidateHash, storedHash)) {
      return response.status(401).json({ error: "Email or password is incorrect." });
    }
    const token = await issueSession(pool, user.user_id);
    setSessionCookie(response, token);
    response.json({
      user: {
        user_id: user.user_id,
        full_name: user.full_name,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    console.error("Could not sign in:", error);
    response.status(500).json({ error: "Could not sign in." });
  }
});

app.post("/api/auth/logout", async (request, response) => {
  const token = getSessionToken(request);
  try {
    if (token) {
      await pool.query("DELETE FROM auth_sessions WHERE token_hash = $1", [hashSessionToken(token)]);
    }
    clearSessionCookie(response);
    response.json({ message: "Signed out." });
  } catch (error) {
    console.error("Could not sign out:", error);
    response.status(500).json({ error: "Could not sign out." });
  }
});

app.post("/api/contact-messages", async (request, response) => {
  const senderName =
    typeof request.body?.name === "string" ? request.body.name.trim() : "";
  const messageBody =
    typeof request.body?.message === "string" ? request.body.message.trim() : "";

  if (!senderName || senderName.length > 100) {
    return response.status(400).json({
      error: "Name is required and must be 100 characters or fewer.",
    });
  }
  if (!messageBody || messageBody.length > 5000) {
    return response.status(400).json({
      error: "Message is required and must be 5000 characters or fewer.",
    });
  }

  try {
    const result = await pool.query(
      `INSERT INTO contact_messages (sender_name, message_body)
       VALUES ($1, $2)
       RETURNING message_id, sender_name, message_body, owner_reply, replied_at, created_at`,
      [senderName, messageBody],
    );
    response.status(201).json({
      message: "Your message has been sent.",
      contactMessage: result.rows[0],
    });
  } catch (error) {
    console.error("Could not save contact message:", error);
    response.status(500).json({ error: "Could not save your message." });
  }
});

app.get("/api/contact-messages", requireOwner, async (_request, response) => {
  try {
    const result = await pool.query(
      `SELECT message_id, sender_name, message_body, owner_reply, replied_at, created_at
       FROM contact_messages
       ORDER BY created_at DESC, message_id DESC`,
    );
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load contact messages:", error);
    response.status(500).json({ error: "Could not load contact messages." });
  }
});

app.patch("/api/contact-messages/:id/reply", requireOwner, async (request, response) => {
  const messageId = request.params.id;
  if (!/^[1-9]\d*$/.test(messageId)) {
    return response.status(400).json({ error: "Message ID is invalid." });
  }

  const ownerReply =
    typeof request.body?.reply === "string" ? request.body.reply.trim() : "";
  if (!ownerReply || ownerReply.length > 5000) {
    return response.status(400).json({
      error: "Reply is required and must be 5000 characters or fewer.",
    });
  }

  try {
    const result = await pool.query(
      `UPDATE contact_messages
       SET owner_reply = $2, replied_at = NOW()
       WHERE message_id = $1
       RETURNING message_id, sender_name, message_body, owner_reply, replied_at, created_at`,
      [messageId, ownerReply],
    );
    if (!result.rowCount) {
      return response.status(404).json({ error: "Contact message not found." });
    }
    response.json(result.rows[0]);
  } catch (error) {
    console.error("Could not save contact reply:", error);
    response.status(500).json({ error: "Could not save your reply." });
  }
});

const imageTables = {
  slides: "slide_photos",
  content: "content_photos",
  logo: "logo_photos",
};
const videoTables = {
  slides: "slide_videos",
  content: "content_videos",
};
const allowedImageTypes = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);
const allowedVideoTypes = new Set(["video/mp4", "video/webm", "video/ogg", "video/quicktime"]);

function getImageTable(category) {
  return Object.hasOwn(imageTables, category) ? imageTables[category] : undefined;
}

function getVideoTable(category) {
  return Object.hasOwn(videoTables, category) ? videoTables[category] : undefined;
}

app.get("/api/images/:category", async (request, response) => {
  const table = getImageTable(request.params.category);
  if (!table) return response.status(404).json({ error: "Image category not found." });

  try {
    const result = await pool.query(
      `SELECT photo_id, photo_name, description, mime_type,
              octet_length(photo_data) AS file_size
       FROM ${table} ORDER BY photo_id DESC`,
    );
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load images:", error);
    response.status(500).json({ error: "Could not load images." });
  }
});

app.post(
  "/api/images/:category",
  requireOwner,
  express.raw({ type: "*/*", limit: "5mb" }),
  async (request, response) => {
    const table = getImageTable(request.params.category);
    if (!table) return response.status(404).json({ error: "Image category not found." });

    const mimeType = request.get("content-type")?.split(";")[0].trim().toLowerCase();
    if (!allowedImageTypes.has(mimeType)) {
      return response.status(415).json({ error: "Use a JPEG, PNG, WebP, or GIF image." });
    }

    const photoName =
      typeof request.query.name === "string" ? request.query.name.trim() : "";
    const description =
      typeof request.query.description === "string" ? request.query.description.trim() : "";
    if (!photoName || photoName.length > 255) {
      return response.status(400).json({ error: "Image name is required and must be 255 characters or fewer." });
    }
    if (description.length > 1000) {
      return response.status(400).json({ error: "Description must be 1000 characters or fewer." });
    }
    if (!Buffer.isBuffer(request.body) || !request.body.length) {
      return response.status(400).json({ error: "Choose an image to upload." });
    }

    try {
      const result = await pool.query(
        `INSERT INTO ${table} (photo_name, description, mime_type, photo_data)
         VALUES ($1, $2, $3, $4)
         RETURNING photo_id, photo_name, description, mime_type,
                   octet_length(photo_data) AS file_size`,
        [photoName, description, mimeType, request.body],
      );
      response.status(201).json(result.rows[0]);
    } catch (error) {
      console.error("Could not save image:", error);
      response.status(500).json({ error: "Could not save image." });
    }
  },
);

app.put(
  "/api/images/:category/:id",
  requireOwner,
  express.raw({ type: "*/*", limit: "5mb" }),
  async (request, response) => {
    const table = getImageTable(request.params.category);
    if (!table) return response.status(404).json({ error: "Image category not found." });
    if (!/^[1-9]\d*$/.test(request.params.id)) {
      return response.status(400).json({ error: "Image ID is invalid." });
    }

    const hasImage = Buffer.isBuffer(request.body) && request.body.length > 0;
    const mimeType = request.get("content-type")?.split(";")[0].trim().toLowerCase();
    const photoName =
      typeof (hasImage ? request.query.name : request.body?.name) === "string"
        ? (hasImage ? request.query.name : request.body.name).trim()
        : "";
    const description =
      typeof (hasImage ? request.query.description : request.body?.description) === "string"
        ? (hasImage ? request.query.description : request.body.description).trim()
        : "";

    if (!photoName || photoName.length > 255) {
      return response.status(400).json({ error: "Image name is required and must be 255 characters or fewer." });
    }
    if (description.length > 1000) {
      return response.status(400).json({ error: "Description must be 1000 characters or fewer." });
    }
    if (hasImage && !allowedImageTypes.has(mimeType)) {
      return response.status(415).json({ error: "Use a JPEG, PNG, WebP, or GIF image." });
    }

    try {
      const result = hasImage
        ? await pool.query(
            `UPDATE ${table}
             SET photo_name = $2, description = $3, mime_type = $4, photo_data = $5
             WHERE photo_id = $1
             RETURNING photo_id, photo_name, description, mime_type,
                       octet_length(photo_data) AS file_size`,
            [request.params.id, photoName, description, mimeType, request.body],
          )
        : await pool.query(
            `UPDATE ${table}
             SET photo_name = $2, description = $3
             WHERE photo_id = $1
             RETURNING photo_id, photo_name, description, mime_type,
                       octet_length(photo_data) AS file_size`,
            [request.params.id, photoName, description],
          );
      if (!result.rowCount) return response.status(404).json({ error: "Image not found." });
      response.json(result.rows[0]);
    } catch (error) {
      console.error("Could not update image:", error);
      response.status(500).json({ error: "Could not update image." });
    }
  },
);

app.get("/api/images/:category/:id/file", async (request, response) => {
  const table = getImageTable(request.params.category);
  if (!table) return response.status(404).json({ error: "Image category not found." });
  if (!/^[1-9]\d*$/.test(request.params.id)) {
    return response.status(400).json({ error: "Image ID is invalid." });
  }

  try {
    const result = await pool.query(
      `SELECT mime_type, photo_data FROM ${table} WHERE photo_id = $1`,
      [request.params.id],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Image not found." });
    response
      .set("X-Content-Type-Options", "nosniff")
      .type(result.rows[0].mime_type)
      .send(result.rows[0].photo_data);
  } catch (error) {
    console.error("Could not retrieve image:", error);
    response.status(500).json({ error: "Could not retrieve image." });
  }
});

app.delete("/api/images/:category/:id", requireOwner, async (request, response) => {
  const table = getImageTable(request.params.category);
  if (!table) return response.status(404).json({ error: "Image category not found." });
  if (!/^[1-9]\d*$/.test(request.params.id)) {
    return response.status(400).json({ error: "Image ID is invalid." });
  }

  try {
    const result = await pool.query(
      `DELETE FROM ${table} WHERE photo_id = $1 RETURNING photo_id`,
      [request.params.id],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Image not found." });
    response.json({ message: "Image deleted successfully." });
  } catch (error) {
    console.error("Could not delete image:", error);
    response.status(500).json({ error: "Could not delete image." });
  }
});

app.get("/api/videos/:category", async (request, response) => {
  const table = getVideoTable(request.params.category);
  if (!table) return response.status(404).json({ error: "Video category not found." });

  try {
    const result = await pool.query(
      `SELECT video_id, video_name, description, mime_type,
              octet_length(video_data) AS file_size
       FROM ${table} ORDER BY video_id DESC`,
    );
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load videos:", error);
    response.status(500).json({ error: "Could not load videos." });
  }
});

app.post(
  "/api/videos/:category",
  requireOwner,
  express.raw({ type: "*/*", limit: "100mb" }),
  async (request, response) => {
    const table = getVideoTable(request.params.category);
    if (!table) return response.status(404).json({ error: "Video category not found." });

    const mimeType = request.get("content-type")?.split(";")[0].trim().toLowerCase();
    if (!allowedVideoTypes.has(mimeType)) {
      return response.status(415).json({ error: "Use an MP4, WebM, Ogg, or QuickTime video." });
    }

    const videoName = typeof request.query.name === "string" ? request.query.name.trim() : "";
    const description =
      typeof request.query.description === "string" ? request.query.description.trim() : "";
    if (!videoName || videoName.length > 255) {
      return response.status(400).json({ error: "Video name is required and must be 255 characters or fewer." });
    }
    if (description.length > 1000) {
      return response.status(400).json({ error: "Description must be 1000 characters or fewer." });
    }
    if (!Buffer.isBuffer(request.body) || !request.body.length) {
      return response.status(400).json({ error: "Choose a video to upload." });
    }

    try {
      const result = await pool.query(
        `INSERT INTO ${table} (video_name, description, mime_type, video_data)
         VALUES ($1, $2, $3, $4)
         RETURNING video_id, video_name, description, mime_type,
                   octet_length(video_data) AS file_size`,
        [videoName, description, mimeType, request.body],
      );
      response.status(201).json(result.rows[0]);
    } catch (error) {
      console.error("Could not save video:", error);
      response.status(500).json({ error: "Could not save video." });
    }
  },
);

app.put(
  "/api/videos/:category/:id",
  requireOwner,
  express.raw({ type: "*/*", limit: "100mb" }),
  async (request, response) => {
    const table = getVideoTable(request.params.category);
    if (!table) return response.status(404).json({ error: "Video category not found." });
    if (!/^[1-9]\d*$/.test(request.params.id)) {
      return response.status(400).json({ error: "Video ID is invalid." });
    }

    const hasVideo = Buffer.isBuffer(request.body) && request.body.length > 0;
    const mimeType = request.get("content-type")?.split(";")[0].trim().toLowerCase();
    const videoName =
      typeof (hasVideo ? request.query.name : request.body?.name) === "string"
        ? (hasVideo ? request.query.name : request.body.name).trim()
        : "";
    const description =
      typeof (hasVideo ? request.query.description : request.body?.description) === "string"
        ? (hasVideo ? request.query.description : request.body.description).trim()
        : "";

    if (!videoName || videoName.length > 255) {
      return response.status(400).json({ error: "Video name is required and must be 255 characters or fewer." });
    }
    if (description.length > 1000) {
      return response.status(400).json({ error: "Description must be 1000 characters or fewer." });
    }
    if (hasVideo && !allowedVideoTypes.has(mimeType)) {
      return response.status(415).json({ error: "Use an MP4, WebM, Ogg, or QuickTime video." });
    }

    try {
      const result = hasVideo
        ? await pool.query(
            `UPDATE ${table}
             SET video_name = $2, description = $3, mime_type = $4, video_data = $5
             WHERE video_id = $1
             RETURNING video_id, video_name, description, mime_type,
                       octet_length(video_data) AS file_size`,
            [request.params.id, videoName, description, mimeType, request.body],
          )
        : await pool.query(
            `UPDATE ${table}
             SET video_name = $2, description = $3
             WHERE video_id = $1
             RETURNING video_id, video_name, description, mime_type,
                       octet_length(video_data) AS file_size`,
            [request.params.id, videoName, description],
          );
      if (!result.rowCount) return response.status(404).json({ error: "Video not found." });
      response.json(result.rows[0]);
    } catch (error) {
      console.error("Could not update video:", error);
      response.status(500).json({ error: "Could not update video." });
    }
  },
);

app.get("/api/videos/:category/:id/file", async (request, response) => {
  const table = getVideoTable(request.params.category);
  if (!table) return response.status(404).json({ error: "Video category not found." });
  if (!/^[1-9]\d*$/.test(request.params.id)) {
    return response.status(400).json({ error: "Video ID is invalid." });
  }

  try {
    const result = await pool.query(
      `SELECT mime_type, video_data FROM ${table} WHERE video_id = $1`,
      [request.params.id],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Video not found." });
    const { mime_type: mimeType, video_data: videoData } = result.rows[0];
    response
      .set("X-Content-Type-Options", "nosniff")
      .set("Accept-Ranges", "bytes")
      .type(mimeType);

    const range = request.get("range");
    if (!range) return response.set("Content-Length", videoData.length).send(videoData);

    const match = /^bytes=(\d*)-(\d*)$/.exec(range);
    if (!match || (!match[1] && !match[2])) {
      return response.status(416).set("Content-Range", `bytes */${videoData.length}`).end();
    }

    const suffixLength = Number(match[2]);
    const start = match[1] ? Number(match[1]) : Math.max(videoData.length - suffixLength, 0);
    const end = match[1] && match[2]
      ? Math.min(Number(match[2]), videoData.length - 1)
      : videoData.length - 1;
    if (start >= videoData.length || start > end) {
      return response.status(416).set("Content-Range", `bytes */${videoData.length}`).end();
    }

    const chunk = videoData.subarray(start, end + 1);
    return response
      .status(206)
      .set("Content-Range", `bytes ${start}-${end}/${videoData.length}`)
      .set("Content-Length", chunk.length)
      .send(chunk);
  } catch (error) {
    console.error("Could not retrieve video:", error);
    response.status(500).json({ error: "Could not retrieve video." });
  }
});

app.delete("/api/videos/:category/:id", requireOwner, async (request, response) => {
  const table = getVideoTable(request.params.category);
  if (!table) return response.status(404).json({ error: "Video category not found." });
  if (!/^[1-9]\d*$/.test(request.params.id)) {
    return response.status(400).json({ error: "Video ID is invalid." });
  }

  try {
    const result = await pool.query(
      `DELETE FROM ${table} WHERE video_id = $1 RETURNING video_id`,
      [request.params.id],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Video not found." });
    response.json({ message: "Video deleted successfully." });
  } catch (error) {
    console.error("Could not delete video:", error);
    response.status(500).json({ error: "Could not delete video." });
  }
});

app.get("/api/apartments", requireOwner, async (_request, response) => {
  try {
    const result = await pool.query(
      `SELECT apartment_id, apartment_name, apartment_rooms, type, floor
       FROM apartments ORDER BY apartment_id ASC`,
    );
    response.json(result.rows);
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.post("/api/apartments", requireOwner, async (request, response) => {
  const { value, errors } = validateApartment(request.body || {});
  if (errors) return response.status(400).json({ error: errors.join(" ") });

  try {
    const result = await pool.query(
      `INSERT INTO apartments (apartment_id, apartment_name, apartment_rooms, type, floor)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING apartment_id, apartment_name, apartment_rooms, type, floor`,
      [
        value.apartment_id,
        value.apartment_name,
        value.apartment_rooms,
        value.type,
        value.floor,
      ],
    );
    response.status(201).json(result.rows[0]);
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.put("/api/apartments/:id", requireOwner, async (request, response) => {
  const id = Number(request.params.id);
  if (!Number.isInteger(id) || id < 1) {
    return response.status(400).json({ error: "Apartment ID must be a positive whole number." });
  }

  const { value, errors } = validateApartment({
    ...request.body,
    apartment_id: id,
  });
  if (errors) return response.status(400).json({ error: errors.join(" ") });

  try {
    const result = await pool.query(
      `UPDATE apartments
       SET apartment_name = $2, apartment_rooms = $3, type = $4, floor = $5, updated_at = NOW()
       WHERE apartment_id = $1
       RETURNING apartment_id, apartment_name, apartment_rooms, type, floor`,
      [
        id,
        value.apartment_name,
        value.apartment_rooms,
        value.type,
        value.floor,
      ],
    );
    if (!result.rowCount) {
      return response.status(404).json({ error: "Apartment not found." });
    }
    response.json(result.rows[0]);
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.delete("/api/apartments/:id", requireOwner, async (request, response) => {
  const id = Number(request.params.id);
  if (!Number.isInteger(id) || id < 1) {
    return response.status(400).json({ error: "Apartment ID must be a positive whole number." });
  }

  try {
    const result = await pool.query(
      "DELETE FROM apartments WHERE apartment_id = $1 RETURNING apartment_id",
      [id],
    );
    if (!result.rowCount) {
      return response.status(404).json({ error: "Apartment not found." });
    }
    response.json({ message: "Apartment deleted successfully." });
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.use((error, request, response, _next) => {
  if (error.status === 413) {
    const message = request.path.startsWith("/api/videos/")
      ? "Video must be 100 MB or smaller."
      : "Image must be 5 MB or smaller.";
    return response.status(413).json({ error: message });
  }
  if (error instanceof SyntaxError && "body" in error) {
    return response.status(400).json({ error: "Request body must be valid JSON." });
  }
  console.error("Unexpected server error:", error);
  response.status(500).json({ error: "An unexpected server error occurred." });
});

export function initializeApp() {
  if (!databaseInitialization) {
    databaseInitialization = initializeDatabase().catch((error) => {
      databaseInitialization = undefined;
      throw error;
    });
  }
  return databaseInitialization;
}

export default app;
