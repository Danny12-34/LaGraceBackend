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
const expenseReceiptTypes = new Set([
  "application/pdf",
  "image/jpeg",
  "image/png",
  "image/webp",
]);
const expenseReceiptMaxBytes = 10 * 1024 * 1024;
const apartmentPhotoTypes = new Set(["image/jpeg", "image/png", "image/webp", "image/gif"]);
const apartmentPhotoMaxBytes = 5 * 1024 * 1024;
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

function hashPasswordResetToken(token) {
  return createHash("sha256").update(token).digest("hex");
}

function hashChargeSummaryToken(token) {
  return createHash("sha256").update(token).digest("hex");
}

function hashBookingToken(token) {
  return createHash("sha256").update(token).digest("hex");
}

export async function refreshApartmentStatuses(queryable = pool, tenantId = null) {
  await queryable.query(
    tenantId
      ? `
        UPDATE apartments a
        SET unit_status = CASE
          WHEN t.departure_date >= CURRENT_DATE THEN 'Occupied'
          ELSE 'Available'
        END,
        updated_at = NOW()
        FROM tenants t
        WHERE t.tenant_id = $1 AND a.apartment_id = t.apartment_id
      `
      : `
    UPDATE apartments a
    SET unit_status = CASE
      WHEN EXISTS (
        SELECT 1 FROM tenants t
        WHERE t.apartment_id = a.apartment_id
          AND t.departure_date >= CURRENT_DATE
      ) THEN 'Occupied'
      ELSE 'Available'
    END,
    updated_at = NOW()
  `,
    tenantId ? [tenantId] : undefined,
  );
}

async function hasBookingDateConflict(
  queryable,
  apartmentId,
  arrivalDate,
  departureDate,
  excludedBookingId = null,
) {
  const result = await queryable.query(
    `
      SELECT 1
      FROM tenants
      WHERE apartment_id = $1
        AND $2 <= departure_date
        AND $3 >= arrival_date
      UNION ALL
      SELECT 1
      FROM booking_requests
      WHERE apartment_id = $1
        AND status = 'pending'
        AND ($4::BIGINT IS NULL OR booking_id <> $4)
        AND $2 <= departure_date
        AND $3 >= arrival_date
      LIMIT 1
    `,
    [apartmentId, arrivalDate, departureDate, excludedBookingId],
  );
  return result.rowCount > 0;
}

function isValidUserId(userId) {
  return /^[1-9]\d*$/.test(userId) && BigInt(userId) <= 9223372036854775807n;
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

async function requireAuthenticated(request, response, next) {
  try {
    const user = await findSessionUser(request);
    if (!user) return response.status(401).json({ error: "Please sign in to continue." });
    request.user = user;
    next();
  } catch (error) {
    console.error("Could not verify session:", error);
    response.status(500).json({ error: "Could not verify your session." });
  }
}

async function requireOwner(request, response, next) {
  await requireAuthenticated(request, response, () => {
    if (request.user.role !== "owner") {
      return response.status(403).json({ error: "Owner access is required." });
    }
    next();
  });
}

function validateTenantStayDates(body) {
  const arrivalDate = typeof body.arrival_date === "string" ? body.arrival_date : "";
  const departureDate = typeof body.departure_date === "string" ? body.departure_date : "";
  const errors = [];
  const parseDate = (value) => {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
    const date = new Date(`${value}T00:00:00.000Z`);
    return !Number.isNaN(date.getTime()) &&
      date.toISOString().slice(0, 10) === value &&
      value >= "0001-01-01"
      ? date
      : null;
  };
  const arrival = parseDate(arrivalDate);
  const departure = parseDate(departureDate);

  if (!arrival) errors.push("Enter a valid arrival date.");
  if (!departure) errors.push("Enter a valid departure date.");
  if (arrival && departure && departureDate < arrivalDate) {
    errors.push("Departure date must be on or after the arrival date.");
  }

  return {
    errors,
    value: { arrival_date: arrivalDate, departure_date: departureDate },
  };
}

function validateTenant(body) {
  const errors = [];
  const { value: stayDates, errors: stayDateErrors } = validateTenantStayDates(body);
  const parseInteger = (value) => {
    if (typeof value !== "number" && typeof value !== "string") return NaN;
    if (typeof value === "string" && !value.trim()) return NaN;
    return Number(value);
  };
  const fullName = typeof body.full_name === "string" ? body.full_name.trim() : "";
  const nationality = typeof body.nationality === "string" ? body.nationality.trim() : "";
  const gender = body.gender;
  const dateOfBirth = typeof body.date_of_birth === "string" ? body.date_of_birth : "";
  const apartmentId = parseInteger(body.apartment_id);
  const numberOfAdults = parseInteger(body.number_of_adults);
  const numberOfChildren = parseInteger(body.number_of_children);
  const rentAmount = String(body.rent_amount ?? "");
  const securityDeposit = String(body.security_deposit ?? "");
  const validAmount = /^(?:\d{1,10})(?:\.\d{1,2})?$/.test(rentAmount);
  const validDeposit = /^(?:\d{1,10})(?:\.\d{1,2})?$/.test(securityDeposit);
  const rentCents = validAmount
    ? BigInt(rentAmount.split(".")[0]) * 100n + BigInt((rentAmount.split(".")[1] || "").padEnd(2, "0"))
    : null;
  const depositCents = validDeposit
    ? BigInt(securityDeposit.split(".")[0]) * 100n + BigInt((securityDeposit.split(".")[1] || "").padEnd(2, "0"))
    : null;

  if (!fullName || fullName.length > 150) {
    errors.push("Tenant name is required and must be 150 characters or fewer.");
  }
  if (!Number.isInteger(apartmentId) || apartmentId < 1) {
    errors.push("Select a valid apartment unit.");
  }
  if (!Number.isInteger(numberOfAdults) || numberOfAdults < 0 || numberOfAdults > 2147483647) {
    errors.push("Number of adults must be a non-negative whole number.");
  }
  if (!Number.isInteger(numberOfChildren) || numberOfChildren < 0 || numberOfChildren > 2147483647) {
    errors.push("Number of children must be a non-negative whole number.");
  }
  if (
    Number.isInteger(numberOfAdults) &&
    Number.isInteger(numberOfChildren) &&
    (numberOfAdults + numberOfChildren < 1 || numberOfAdults + numberOfChildren > 2147483647)
  ) {
    errors.push("At least one person is required and the household size must fit the supported range.");
  }
  if (!validAmount) {
    errors.push("Monthly rent must be a non-negative amount with up to two decimal places.");
  }
  if (!validDeposit) {
    errors.push("Security deposit must be a non-negative amount with up to two decimal places.");
  }
  if (
    rentCents !== null &&
    depositCents !== null &&
    rentCents + depositCents > 999999999999n
  ) {
    errors.push("Rent plus security deposit exceeds the supported total.");
  }
  if (!nationality || nationality.length > 100) {
    errors.push("Nationality is required and must be 100 characters or fewer.");
  }
  if (!["Male", "Female", "Other", "Prefer not to say"].includes(gender)) {
    errors.push("Select a valid gender.");
  }
  const parsedDate = /^\d{4}-\d{2}-\d{2}$/.test(dateOfBirth)
    ? new Date(`${dateOfBirth}T00:00:00.000Z`)
    : null;
  const today = new Date().toISOString().slice(0, 10);
  if (
    !parsedDate ||
    Number.isNaN(parsedDate.getTime()) ||
    parsedDate.toISOString().slice(0, 10) !== dateOfBirth ||
    dateOfBirth < "0001-01-01" ||
    dateOfBirth > today
  ) {
    errors.push("Enter a valid date of birth that is not in the future.");
  }
  errors.push(...stayDateErrors);

  if (errors.length) return { errors };
  return {
    value: {
      full_name: fullName,
      apartment_id: apartmentId,
      number_of_adults: numberOfAdults,
      number_of_children: numberOfChildren,
      rent_amount: `${rentAmount.split(".")[0]}.${(rentAmount.split(".")[1] || "").padEnd(2, "0")}`,
      security_deposit: `${securityDeposit.split(".")[0]}.${(securityDeposit.split(".")[1] || "").padEnd(2, "0")}`,
      nationality,
      gender,
      date_of_birth: dateOfBirth,
      ...stayDates,
    },
  };
}

const tenantSelect = `
  SELECT t.tenant_id, t.user_id, u.email, t.full_name,
         t.apartment_id, a.apartment_name, a.apartment_rooms,
         a.type AS apartment_type, a.floor AS apartment_floor, t.number_of_adults,
         t.number_of_children, t.rent_amount, t.security_deposit,
         t.total_amount, t.nationality, t.gender, t.date_of_birth,
         t.arrival_date, t.departure_date,
         t.created_at
  FROM tenants t
  JOIN users u ON u.user_id = t.user_id
  JOIN apartments a ON a.apartment_id = t.apartment_id
`;

app.get("/api/tenant-apartments", requireAuthenticated, async (_request, response) => {
  try {
    const result = await pool.query(
      `SELECT apartment_id, apartment_name, price
       FROM apartments
       WHERE unit_status = 'Available'
       ORDER BY apartment_id ASC`,
    );
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load tenant apartment options:", error);
    response.status(500).json({ error: "Could not load apartment units." });
  }
});

app.get("/api/booking-apartments", async (_request, response) => {
  try {
    await refreshApartmentStatuses();
    const result = await pool.query(
      `SELECT apartment_id, apartment_name, apartment_rooms, type, floor, price,
              CASE WHEN EXISTS (
                SELECT 1
                FROM tenants t
                WHERE t.apartment_id = a.apartment_id
                  AND t.departure_date >= CURRENT_DATE
              ) THEN 'Occupied' ELSE 'Available' END AS unit_status,
              photo_data IS NOT NULL AS has_photo,
              COALESCE((
                SELECT json_agg(
                  json_build_object(
                    'arrival_date', to_char(t.arrival_date, 'YYYY-MM-DD'),
                    'departure_date', to_char(t.departure_date, 'YYYY-MM-DD')
                  )
                  ORDER BY t.arrival_date, t.departure_date
                )
                FROM tenants t
                WHERE t.apartment_id = a.apartment_id
                  AND t.departure_date >= CURRENT_DATE
              ), '[]'::json) AS occupied_ranges
       FROM apartments a ORDER BY apartment_id ASC`,
    );
    response.setHeader("Cache-Control", "no-store");
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load booking apartments:", error);
    response.status(500).json({ error: "Could not load apartment units." });
  }
});

app.get("/api/bookings/me", requireAuthenticated, async (request, response) => {
  if (request.user.role !== "resident") {
    return response.status(403).json({ error: "Resident access is required." });
  }
  try {
    const result = await pool.query(
      `SELECT b.*, a.apartment_name, a.apartment_rooms, a.type AS apartment_type,
              a.floor AS apartment_floor, a.price, a.unit_status
       FROM booking_requests b
       JOIN apartments a ON a.apartment_id = b.apartment_id
       WHERE b.user_id = $1`,
      [request.user.user_id],
    );
    response.json({ booking: result.rows[0] || null });
  } catch (error) {
    console.error("Could not load your booking:", error);
    response.status(500).json({ error: "Could not load your booking." });
  }
});

app.post("/api/bookings", requireAuthenticated, async (request, response) => {
  if (request.user.role !== "resident") {
    return response.status(403).json({ error: "Resident access is required to submit a booking." });
  }
  const { value, errors } = validateTenant(request.body || {});
  if (errors) return response.status(400).json({ error: errors.join(" ") });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock($1)", [value.apartment_id]);
    if (
      await hasBookingDateConflict(
        client,
        value.apartment_id,
        value.arrival_date,
        value.departure_date,
      )
    ) {
      await client.query("ROLLBACK");
      return response.status(409).json({
        error: "The selected dates overlap an existing occupied period.",
      });
    }

    const verificationToken = randomBytes(32).toString("hex");
    const inserted = await client.query(
      `INSERT INTO booking_requests (
         user_id, apartment_id, full_name, number_of_adults, number_of_children,
         rent_amount, security_deposit, nationality, gender, date_of_birth,
         arrival_date, departure_date, verification_token_hash
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
       RETURNING *`,
      [
        request.user.user_id,
        value.apartment_id,
        value.full_name,
        value.number_of_adults,
        value.number_of_children,
        value.rent_amount,
        value.security_deposit,
        value.nationality,
        value.gender,
        value.date_of_birth,
        value.arrival_date,
        value.departure_date,
        hashBookingToken(verificationToken),
      ],
    );
    await client.query("COMMIT");
    response.status(201).json({ booking: inserted.rows[0], verification_token: verificationToken });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") {
      return response.status(409).json({ error: "A booking already exists for this account." });
    }
    if (error.code === "23514" || error.code === "23502" || error.code === "22P02") {
      return response.status(400).json({ error: "Booking details are invalid." });
    }
    console.error("Could not submit booking:", error);
    response.status(500).json({ error: "Could not submit your booking." });
  } finally {
    client.release();
  }
});

app.get("/api/tenants", requireOwner, async (_request, response) => {
  try {
    const result = await pool.query(
      `${tenantSelect} ORDER BY t.created_at DESC, t.tenant_id DESC`,
    );
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load tenants:", error);
    response.status(500).json({ error: "Could not load tenants." });
  }
});

app.get("/api/bookings", requireOwner, async (_request, response) => {
  try {
    const result = await pool.query(
      `SELECT b.*, a.apartment_name, a.apartment_rooms, a.type AS apartment_type,
              a.floor AS apartment_floor, a.price, a.unit_status
       FROM booking_requests b
       JOIN apartments a ON a.apartment_id = b.apartment_id
       ORDER BY b.created_at DESC, b.booking_id DESC`,
    );
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load bookings:", error);
    response.status(500).json({ error: "Could not load bookings." });
  }
});

app.patch("/api/bookings/:id/approve", requireOwner, async (request, response) => {
  const bookingId = request.params.id;
  if (!/^[1-9]\d*$/.test(bookingId) || BigInt(bookingId) > 9223372036854775807n) {
    return response.status(400).json({ error: "Booking ID is invalid." });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const bookingResult = await client.query(
      `SELECT * FROM booking_requests WHERE booking_id = $1 FOR UPDATE`,
      [bookingId],
    );
    const booking = bookingResult.rows[0];
    if (!booking) {
      await client.query("ROLLBACK");
      return response.status(404).json({ error: "Booking not found." });
    }
    if (booking.status !== "pending") {
      await client.query("ROLLBACK");
      return response.status(409).json({ error: "This booking has already been reviewed." });
    }

    await client.query("SELECT pg_advisory_xact_lock($1)", [booking.apartment_id]);
    if (
      await hasBookingDateConflict(
        client,
        booking.apartment_id,
        booking.arrival_date,
        booking.departure_date,
        booking.booking_id,
      )
    ) {
      await client.query("ROLLBACK");
      return response.status(409).json({
        error: "The selected dates overlap an existing occupied period.",
      });
    }

    await client.query(
      `INSERT INTO tenants (
         user_id, apartment_id, full_name, number_of_adults, number_of_children,
         rent_amount, security_deposit, nationality, gender, date_of_birth,
         arrival_date, departure_date
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        booking.user_id,
        booking.apartment_id,
        booking.full_name,
        booking.number_of_adults,
        booking.number_of_children,
        booking.rent_amount,
        booking.security_deposit,
        booking.nationality,
        booking.gender,
        booking.date_of_birth,
        booking.arrival_date,
        booking.departure_date,
      ],
    );
    await client.query(
      `UPDATE booking_requests
       SET status = 'approved', reviewed_at = NOW(), reviewed_by = $2
       WHERE booking_id = $1`,
      [bookingId, request.user.user_id],
    );
    await client.query(
      `UPDATE apartments SET unit_status = 'Occupied', updated_at = NOW()
       WHERE apartment_id = $1`,
      [booking.apartment_id],
    );
    await client.query("COMMIT");
    response.json({ message: "Booking approved." });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") {
      return response.status(409).json({ error: "This resident already has a tenant registration." });
    }
    console.error("Could not approve booking:", error);
    response.status(500).json({ error: "Could not approve this booking." });
  } finally {
    client.release();
  }
});

app.patch("/api/bookings/:id/reject", requireOwner, async (request, response) => {
  const bookingId = request.params.id;
  if (!/^[1-9]\d*$/.test(bookingId) || BigInt(bookingId) > 9223372036854775807n) {
    return response.status(400).json({ error: "Booking ID is invalid." });
  }
  try {
    const result = await pool.query(
      `UPDATE booking_requests
       SET status = 'rejected', reviewed_at = NOW(), reviewed_by = $2
       WHERE booking_id = $1 AND status = 'pending'
       RETURNING booking_id`,
      [bookingId, request.user.user_id],
    );
    if (!result.rowCount) return response.status(409).json({ error: "Booking was not found or already reviewed." });
    response.json({ message: "Booking rejected." });
  } catch (error) {
    console.error("Could not reject booking:", error);
    response.status(500).json({ error: "Could not reject this booking." });
  }
});

app.get("/api/bookings/verify/:token", async (request, response) => {
  const token = typeof request.params.token === "string" ? request.params.token.toLowerCase() : "";
  if (!/^[a-f0-9]{64}$/.test(token)) {
    return response.status(400).json({ error: "Booking reference is invalid." });
  }
  try {
    const result = await pool.query(
      `SELECT b.*, a.apartment_name, a.apartment_rooms, a.type AS apartment_type,
              a.floor AS apartment_floor, a.price
       FROM booking_requests b
       JOIN apartments a ON a.apartment_id = b.apartment_id
       WHERE b.verification_token_hash = $1 AND b.status = 'approved'`,
      [hashBookingToken(token)],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Approved booking was not found." });
    response.json({ booking: result.rows[0] });
  } catch (error) {
    console.error("Could not verify booking:", error);
    response.status(500).json({ error: "Could not verify this booking." });
  }
});

app.get("/api/tenants/me", requireAuthenticated, async (request, response) => {
  try {
    const result = await pool.query(
      `${tenantSelect} WHERE t.user_id = $1`,
      [request.user.user_id],
    );
    response.json({ tenant: result.rows[0] || null });
  } catch (error) {
    console.error("Could not load your tenant registration:", error);
    response.status(500).json({ error: "Could not load your tenant registration." });
  }
});

app.post("/api/tenants/me/charge-summary", requireAuthenticated, async (request, response) => {
  if (request.user.role !== "resident") {
    return response.status(403).json({ error: "Resident access is required to create a charge summary." });
  }

  try {
    const tenantResult = await pool.query(
      `${tenantSelect} WHERE t.user_id = $1`,
      [request.user.user_id],
    );
    const tenant = tenantResult.rows[0];
    if (!tenant) return response.status(404).json({ error: "No resident record is linked to this account." });

    const verificationToken = randomBytes(32).toString("hex");
    const snapshot = {
      document_type: "Resident Charge Summary",
      document_reference: randomBytes(8).toString("hex").toUpperCase(),
      resident_name: tenant.full_name,
      apartment_name: tenant.apartment_name,
      apartment_id: tenant.apartment_id,
      rent_amount: String(tenant.rent_amount),
      security_deposit: String(tenant.security_deposit),
      total_amount: String(tenant.total_amount),
      arrival_date: tenant.arrival_date,
      departure_date: tenant.departure_date,
      issued_at: new Date().toISOString(),
    };
    await pool.query(
      `INSERT INTO resident_charge_summaries (user_id, token_hash, snapshot)
       VALUES ($1, $2, $3::jsonb)`,
      [request.user.user_id, hashChargeSummaryToken(verificationToken), JSON.stringify(snapshot)],
    );
    response.status(201).json({ verification_token: verificationToken, snapshot });
  } catch (error) {
    console.error("Could not create resident charge summary:", error);
    response.status(500).json({ error: "Could not create your charge summary." });
  }
});

app.get("/api/charge-summaries/verify/:token", async (request, response) => {
  const token = typeof request.params.token === "string" ? request.params.token.toLowerCase() : "";
  if (!/^[a-f0-9]{64}$/.test(token)) {
    return response.status(400).json({ error: "Charge summary reference is invalid." });
  }

  try {
    const result = await pool.query(
      `SELECT snapshot, created_at
       FROM resident_charge_summaries
       WHERE token_hash = $1`,
      [hashChargeSummaryToken(token)],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Charge summary was not found." });
    response.json(result.rows[0]);
  } catch (error) {
    console.error("Could not verify resident charge summary:", error);
    response.status(500).json({ error: "Could not verify this charge summary." });
  }
});

async function resolveResidentMessageThread(request, response) {
  const residentId = request.params.residentId;
  if (!isValidUserId(residentId)) {
    response.status(400).json({ error: "Resident ID is invalid." });
    return null;
  }
  if (request.user.role === "resident") {
    if (residentId !== String(request.user.user_id)) {
      response.status(403).json({ error: "You can only access your own conversation." });
      return null;
    }
    return request.user.user_id;
  }

  const residentResult = await pool.query(
    "SELECT user_id FROM users WHERE user_id = $1 AND role = 'resident'",
    [residentId],
  );
  if (!residentResult.rowCount) {
    response.status(404).json({ error: "Resident account not found." });
    return null;
  }
  return residentResult.rows[0].user_id;
}

app.get("/api/resident-messages/:residentId", requireAuthenticated, async (request, response) => {
  try {
    const residentId = await resolveResidentMessageThread(request, response);
    if (!residentId) return;
    const result = await pool.query(
      `SELECT message.message_id, message.resident_user_id, message.sender_user_id,
              sender.full_name AS sender_name, sender.role AS sender_role,
              message.message_body, message.created_at
       FROM (
         SELECT message_id, resident_user_id, sender_user_id, message_body, created_at
         FROM resident_messages
         WHERE resident_user_id = $1
         ORDER BY created_at DESC, message_id DESC
         LIMIT 200
       ) AS message
       JOIN users AS sender ON sender.user_id = message.sender_user_id
       ORDER BY message.created_at, message.message_id`,
      [residentId],
    );
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load resident messages:", error);
    response.status(500).json({ error: "Could not load this conversation." });
  }
});

app.post("/api/resident-messages/:residentId", requireAuthenticated, async (request, response) => {
  const messageBody = typeof request.body?.message === "string" ? request.body.message.trim() : "";
  if (!messageBody || messageBody.length > 5000) {
    return response.status(400).json({ error: "Message is required and must be 5000 characters or fewer." });
  }

  try {
    const residentId = await resolveResidentMessageThread(request, response);
    if (!residentId) return;
    const result = await pool.query(
      `INSERT INTO resident_messages (resident_user_id, sender_user_id, message_body)
       VALUES ($1, $2, $3)
       RETURNING message_id, resident_user_id, sender_user_id, message_body, created_at`,
      [residentId, request.user.user_id, messageBody],
    );
    response.status(201).json({
      ...result.rows[0],
      sender_name: request.user.full_name,
      sender_role: request.user.role,
    });
  } catch (error) {
    console.error("Could not send resident message:", error);
    response.status(500).json({ error: "Could not send your message." });
  }
});

app.get("/api/tenants/:id", requireOwner, async (request, response) => {
  const tenantId = request.params.id;
  if (!/^[1-9]\d*$/.test(tenantId) || BigInt(tenantId) > 9223372036854775807n) {
    return response.status(400).json({ error: "Tenant ID is invalid." });
  }

  try {
    const result = await pool.query(
      `${tenantSelect} WHERE t.tenant_id = $1`,
      [tenantId],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Tenant not found." });
    response.json({ tenant: result.rows[0] });
  } catch (error) {
    console.error("Could not load tenant details:", error);
    response.status(500).json({ error: "Could not load tenant details." });
  }
});

app.post("/api/tenants", requireAuthenticated, async (request, response) => {
  const { value, errors } = validateTenant(request.body || {});
  if (errors) return response.status(400).json({ error: errors.join(" ") });

  let accountId = request.user.user_id;
  if (request.user.role === "owner") {
    const email =
      typeof request.body?.email === "string"
        ? request.body.email.trim().toLowerCase()
        : "";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return response.status(400).json({ error: "Select an account with a valid email address." });
    }
    try {
      const accountResult = await pool.query(
        "SELECT user_id FROM users WHERE email = $1 AND role = 'resident'",
        [email],
      );
      if (!accountResult.rowCount) {
        return response.status(404).json({ error: "Create a resident account for this email before registering the tenant." });
      }
      accountId = accountResult.rows[0].user_id;
    } catch (error) {
      console.error("Could not find tenant account:", error);
      return response.status(500).json({ error: "Could not verify the tenant account." });
    }
  }

  try {
    const inserted = await pool.query(
      `INSERT INTO tenants (
         user_id, apartment_id, full_name, number_of_adults, number_of_children,
         rent_amount, security_deposit, nationality, gender, date_of_birth,
         arrival_date, departure_date
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       RETURNING tenant_id`,
      [
        accountId,
        value.apartment_id,
        value.full_name,
        value.number_of_adults,
        value.number_of_children,
        value.rent_amount,
        value.security_deposit,
        value.nationality,
        value.gender,
        value.date_of_birth,
        value.arrival_date,
        value.departure_date,
      ],
    );
    const tenantResult = await pool.query(
      `${tenantSelect} WHERE t.tenant_id = $1`,
      [inserted.rows[0].tenant_id],
    );
    await refreshApartmentStatuses();
    response.status(201).json({ tenant: tenantResult.rows[0] });
  } catch (error) {
    if (error.code === "23505") {
      return response.status(409).json({ error: "This account already has a tenant registration." });
    }
    if (error.code === "23503") {
      return response.status(400).json({ error: "The selected apartment unit is no longer available." });
    }
    if (error.code === "23514" || error.code === "23502" || error.code === "22P02") {
      return response.status(400).json({ error: "Tenant details are invalid." });
    }
    console.error("Could not register tenant:", error);
    response.status(500).json({ error: "Could not register tenant." });
  }
});

app.patch("/api/tenants/:id/dates", requireOwner, async (request, response) => {
  const tenantId = request.params.id;
  if (!/^[1-9]\d*$/.test(tenantId) || BigInt(tenantId) > 9223372036854775807n) {
    return response.status(400).json({ error: "Tenant ID is invalid." });
  }
  const { value, errors } = validateTenantStayDates(request.body || {});
  if (errors.length) return response.status(400).json({ error: errors.join(" ") });

  try {
    const updated = await pool.query(
      `UPDATE tenants
       SET arrival_date = $2, departure_date = $3
       WHERE tenant_id = $1
       RETURNING tenant_id`,
      [tenantId, value.arrival_date, value.departure_date],
    );
    if (!updated.rowCount) return response.status(404).json({ error: "Tenant not found." });

    const result = await pool.query(
      `${tenantSelect} WHERE t.tenant_id = $1`,
      [tenantId],
    );
    await refreshApartmentStatuses(pool, tenantId);
    response.json({ tenant: result.rows[0] });
  } catch (error) {
    if (error.code === "23514" || error.code === "22P02") {
      return response.status(400).json({ error: "Stay dates are invalid." });
    }
    console.error("Could not update tenant stay dates:", error);
    response.status(500).json({ error: "Could not update tenant stay dates." });
  }
});

app.put("/api/tenants/:id", requireOwner, async (request, response) => {
  const tenantId = request.params.id;
  if (!/^[1-9]\d*$/.test(tenantId) || BigInt(tenantId) > 9223372036854775807n) {
    return response.status(400).json({ error: "Tenant ID is invalid." });
  }

  const { value, errors } = validateTenant(request.body || {});
  if (errors) return response.status(400).json({ error: errors.join(" ") });

  const email =
    typeof request.body?.email === "string"
      ? request.body.email.trim().toLowerCase()
      : "";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return response.status(400).json({ error: "Enter a valid email address." });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const account = await client.query(
      `SELECT user_id
       FROM tenants
       WHERE tenant_id = $1
       FOR UPDATE`,
      [tenantId],
    );
    if (!account.rowCount) {
      await client.query("ROLLBACK");
      return response.status(404).json({ error: "Tenant not found." });
    }

    await client.query(
      `UPDATE users
       SET full_name = $2, email = $3
       WHERE user_id = $1`,
      [account.rows[0].user_id, value.full_name, email],
    );
    const updated = await client.query(
      `UPDATE tenants
       SET apartment_id = $2, full_name = $3, number_of_adults = $4,
           number_of_children = $5, rent_amount = $6, security_deposit = $7,
           nationality = $8, gender = $9, date_of_birth = $10,
           arrival_date = $11, departure_date = $12
       WHERE tenant_id = $1
       RETURNING tenant_id`,
      [
        tenantId,
        value.apartment_id,
        value.full_name,
        value.number_of_adults,
        value.number_of_children,
        value.rent_amount,
        value.security_deposit,
        value.nationality,
        value.gender,
        value.date_of_birth,
        value.arrival_date,
        value.departure_date,
      ],
    );
    if (!updated.rowCount) {
      await client.query("ROLLBACK");
      return response.status(404).json({ error: "Tenant not found." });
    }

    await refreshApartmentStatuses(client, tenantId);
    await client.query("COMMIT");

    const result = await pool.query(
      `${tenantSelect} WHERE t.tenant_id = $1`,
      [tenantId],
    );
    response.json({ tenant: result.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") {
      return response.status(409).json({ error: "This email address is already in use." });
    }
    if (error.code === "23503") {
      return response.status(400).json({ error: "The selected apartment unit is invalid." });
    }
    if (error.code === "23514" || error.code === "23502" || error.code === "22P02") {
      return response.status(400).json({ error: "Tenant details are invalid." });
    }
    console.error("Could not update tenant:", error);
    response.status(500).json({ error: "Could not update tenant." });
  } finally {
    client.release();
  }
});

app.delete("/api/tenants/:id", requireOwner, async (request, response) => {
  const tenantId = request.params.id;
  if (!/^[1-9]\d*$/.test(tenantId) || BigInt(tenantId) > 9223372036854775807n) {
    return response.status(400).json({ error: "Tenant ID is invalid." });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const deleted = await client.query(
      "DELETE FROM tenants WHERE tenant_id = $1 RETURNING tenant_id",
      [tenantId],
    );
    if (!deleted.rowCount) {
      await client.query("ROLLBACK");
      return response.status(404).json({ error: "Tenant not found." });
    }
    await refreshApartmentStatuses(client);
    await client.query("COMMIT");
    response.json({ message: "Tenant deleted successfully." });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Could not delete tenant:", error);
    response.status(500).json({ error: "Could not delete tenant." });
  } finally {
    client.release();
  }
});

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
  const price = Number(body.price);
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
  if (!Number.isFinite(price) || price < 0) {
    errors.push("Amount must be a non-negative number.");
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
      price,
    },
  };
}

function validateExpense(body) {
  const errors = [];
  const description =
    typeof body.description === "string" ? body.description.trim() : "";
  const amountText = String(body.amount ?? "");
  const amountIsValid = /^(?:\d{1,10})(?:\.\d{1,2})?$/.test(amountText);
  const amountCents = amountIsValid
    ? BigInt(amountText.split(".")[0]) * 100n +
      BigInt((amountText.split(".")[1] || "").padEnd(2, "0"))
    : null;
  const expenseDate =
    typeof body.expense_date === "string" ? body.expense_date : "";
  const parsedDate = /^\d{4}-\d{2}-\d{2}$/.test(expenseDate)
    ? new Date(`${expenseDate}T00:00:00.000Z`)
    : null;

  if (!description || description.length > 160) {
    errors.push("Expense description is required and must be 160 characters or fewer.");
  }
  if (!amountIsValid || amountCents === 0n) {
    errors.push("Amount must be greater than zero with up to two decimal places.");
  } else if (amountCents > 999999999999n) {
    errors.push("Amount exceeds the supported total.");
  }
  if (
    !parsedDate ||
    Number.isNaN(parsedDate.getTime()) ||
    parsedDate.toISOString().slice(0, 10) !== expenseDate ||
    expenseDate < "0001-01-01"
  ) {
    errors.push("Enter a valid expense date.");
  }

  if (errors.length) return { errors };
  return {
    value: {
      description,
      amount: `${amountText.split(".")[0]}.${(amountText.split(".")[1] || "").padEnd(2, "0")}`,
      expense_date: expenseDate,
    },
  };
}

function hasExpectedExpenseReceiptSignature(mimeType, file) {
  if (mimeType === "application/pdf") {
    return file.length >= 5 && file.subarray(0, 5).toString("ascii") === "%PDF-";
  }
  if (mimeType === "image/jpeg") {
    return file.length >= 3 &&
      file[0] === 0xff && file[1] === 0xd8 && file[2] === 0xff;
  }
  if (mimeType === "image/png") {
    return file.length >= 8 &&
      file.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  }
  return mimeType === "image/webp" &&
    file.length >= 12 &&
    file.subarray(0, 4).toString("ascii") === "RIFF" &&
    file.subarray(8, 12).toString("ascii") === "WEBP";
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

app.post("/api/auth/password-reset-requests", async (request, response) => {
  const email = typeof request.body?.email === "string"
    ? request.body.email.trim().toLowerCase()
    : "";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return response.status(400).json({ error: "Enter a valid account email." });
  }

  try {
    const accountResult = await pool.query(
      "SELECT user_id FROM users WHERE email = $1 AND role = 'resident'",
      [email],
    );
    if (accountResult.rowCount) {
      const requestToken = randomBytes(32).toString("hex");
      await pool.query(
        `INSERT INTO password_reset_requests (user_id, token_hash, expires_at)
         VALUES ($1, $2, NOW() + INTERVAL '24 hours')
         ON CONFLICT (user_id) WHERE status = 'pending'
         DO UPDATE SET token_hash = EXCLUDED.token_hash,
                       expires_at = EXCLUDED.expires_at,
                       created_at = NOW()`,
        [accountResult.rows[0].user_id, hashPasswordResetToken(requestToken)],
      );
      return response.json({
        message: "If this email belongs to a resident account, your request has been submitted. You can continue here if the owner approves it.",
        request_token: requestToken,
      });
    }

    response.json({
      message: "If this email belongs to a resident account, your request has been submitted. You can continue here if the owner approves it.",
      request_token: randomBytes(32).toString("hex"),
    });
  } catch (error) {
    console.error("Could not submit password reset request:", error);
    response.status(500).json({ error: "Could not submit your request. Please try again." });
  }
});

app.post("/api/auth/password-reset-requests/status", async (request, response) => {
  const requestToken = typeof request.body?.request_token === "string"
    ? request.body.request_token.toLowerCase()
    : "";
  if (!/^[a-f0-9]{64}$/.test(requestToken)) {
    return response.status(400).json({ error: "Password reset request is invalid." });
  }

  try {
    const result = await pool.query(
      `SELECT status, expires_at > NOW() AS is_valid
       FROM password_reset_requests
       WHERE token_hash = $1`,
      [hashPasswordResetToken(requestToken)],
    );
    if (!result.rowCount) return response.json({ status: "pending" });
    const requestStatus = result.rows[0].is_valid ? result.rows[0].status : "expired";
    response.json({ status: requestStatus });
  } catch (error) {
    console.error("Could not check password reset request:", error);
    response.status(500).json({ error: "Could not check your request. Please try again." });
  }
});

app.post("/api/auth/reset-password", async (request, response) => {
  const email = typeof request.body?.email === "string"
    ? request.body.email.trim().toLowerCase()
    : "";
  const requestToken = typeof request.body?.request_token === "string"
    ? request.body.request_token.trim().toLowerCase()
    : "";
  const password = typeof request.body?.password === "string" ? request.body.password : "";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
      !/^[a-f0-9]{64}$/.test(requestToken)) {
    return response.status(400).json({ error: "This password reset request is invalid or expired." });
  }
  if (password.length < 8 || password.length > 128) {
    return response.status(400).json({ error: "Password must be between 8 and 128 characters." });
  }

  let client;
  let transactionStarted = false;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    transactionStarted = true;
    const requestResult = await client.query(
      `SELECT user_id FROM password_reset_requests
       WHERE token_hash = $1 AND status = 'approved' AND expires_at > NOW()`,
      [hashPasswordResetToken(requestToken)],
    );
    if (!requestResult.rowCount) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      return response.status(400).json({ error: "Your request has not been approved or has expired." });
    }

    const userId = requestResult.rows[0].user_id;
    const accountResult = await client.query(
      "SELECT user_id FROM users WHERE user_id = $1 AND email = $2 AND role = 'resident' FOR UPDATE",
      [userId, email],
    );
    const approvedRequest = await client.query(
      `SELECT request_id FROM password_reset_requests
       WHERE token_hash = $1 AND user_id = $2 AND status = 'approved' AND expires_at > NOW()`,
      [hashPasswordResetToken(requestToken), userId],
    );
    if (!accountResult.rowCount || !approvedRequest.rowCount) {
      await client.query("ROLLBACK");
      transactionStarted = false;
      return response.status(400).json({ error: "Your request has not been approved or has expired." });
    }

    const salt = randomBytes(16).toString("hex");
    const passwordHash = (await scrypt(password, salt, 64)).toString("hex");
    const userUpdate = await client.query(
      "UPDATE users SET password_salt = $1, password_hash = $2 WHERE user_id = $3",
      [salt, passwordHash, userId],
    );
    if (!userUpdate.rowCount) throw new Error("Reset account no longer exists.");
    await client.query("DELETE FROM password_reset_requests WHERE user_id = $1", [userId]);
    await client.query("DELETE FROM auth_sessions WHERE user_id = $1", [userId]);
    await client.query("COMMIT");
    transactionStarted = false;
    clearSessionCookie(response);
    response.json({ message: "Your password has been reset. Please sign in with your new password." });
  } catch (error) {
    if (client && transactionStarted) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        console.error("Could not roll back password reset:", rollbackError);
      }
    }
    console.error("Could not reset password:", error);
    response.status(500).json({ error: "Could not reset your password. Please try again." });
  } finally {
    if (client) client.release();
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

app.get("/api/users", requireOwner, async (_request, response) => {
  try {
    const result = await pool.query(
      `SELECT user_id, full_name, email, role, created_at
       FROM users
       ORDER BY CASE WHEN role = 'owner' THEN 0 ELSE 1 END, full_name, user_id`,
    );
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load users:", error);
    response.status(500).json({ error: "Could not load users." });
  }
});

app.get("/api/password-reset-requests", requireOwner, async (_request, response) => {
  try {
    const result = await pool.query(
      `SELECT request.request_id, request.user_id, request.created_at,
              account.full_name, account.email
       FROM password_reset_requests AS request
       JOIN users AS account ON account.user_id = request.user_id
       WHERE request.status = 'pending'
         AND request.expires_at > NOW()
         AND account.role = 'resident'
       ORDER BY request.created_at`,
    );
    response.json(result.rows);
  } catch (error) {
    console.error("Could not load password reset requests:", error);
    response.status(500).json({ error: "Could not load password reset requests." });
  }
});

app.patch("/api/password-reset-requests/:id", requireOwner, async (request, response) => {
  const requestId = request.params.id;
  const status = request.body?.status;
  if (!isValidUserId(requestId)) {
    return response.status(400).json({ error: "Request ID is invalid." });
  }
  if (!["approved", "rejected"].includes(status)) {
    return response.status(400).json({ error: "Request status must be approved or rejected." });
  }

  try {
    const result = await pool.query(
      `UPDATE password_reset_requests
       SET status = $1,
           expires_at = CASE WHEN $4 = 'approved' THEN NOW() + INTERVAL '30 minutes' ELSE expires_at END,
           reviewed_at = NOW(),
           reviewed_by = $2
       WHERE request_id = $3 AND status = 'pending' AND expires_at > NOW()
       RETURNING request_id`,
      [status, request.user.user_id, requestId, status],
    );
    if (!result.rowCount) {
      return response.status(404).json({ error: "This request is no longer pending or has expired." });
    }
    response.json({ request_id: result.rows[0].request_id, status });
  } catch (error) {
    console.error("Could not update password reset request:", error);
    response.status(500).json({ error: "Could not update password reset request." });
  }
});

app.patch("/api/users/:id/role", requireOwner, async (request, response) => {
  const userId = request.params.id;
  const role = request.body?.role;
  if (!isValidUserId(userId)) {
    return response.status(400).json({ error: "User ID is invalid." });
  }
  if (!["owner", "resident"].includes(role)) {
    return response.status(400).json({ error: "Role must be owner or resident." });
  }
  if (userId === String(request.user.user_id) && role !== "owner") {
    return response.status(400).json({ error: "You cannot change your own owner role." });
  }

  let client;
  let transactionStarted = false;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    transactionStarted = true;
    await client.query("SELECT pg_advisory_xact_lock(190773233)");
    const targetResult = await client.query(
      "SELECT user_id, role FROM users WHERE user_id = $1 FOR UPDATE",
      [userId],
    );
    if (!targetResult.rowCount) {
      await client.query("COMMIT");
      transactionStarted = false;
      return response.status(404).json({ error: "User not found." });
    }

    if (
      targetResult.rows[0].role === "owner" &&
      role !== "owner"
    ) {
      const ownerResult = await client.query(
        "SELECT COUNT(*) AS owner_count FROM users WHERE role = 'owner'",
      );
      if (Number(ownerResult.rows[0].owner_count) <= 1) {
        await client.query("ROLLBACK");
        transactionStarted = false;
        return response.status(409).json({ error: "The last owner cannot be changed to a resident." });
      }
    }

    const result = await client.query(
      `UPDATE users SET role = $2
       WHERE user_id = $1
       RETURNING user_id, full_name, email, role, created_at`,
      [userId, role],
    );
    await client.query("COMMIT");
    transactionStarted = false;
    response.json(result.rows[0]);
  } catch (error) {
    if (client && transactionStarted) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        console.error("Could not roll back user role change:", rollbackError);
      }
    }
    console.error("Could not update user role:", error);
    response.status(500).json({ error: "Could not update user role." });
  } finally {
    if (client) client.release();
  }
});

app.delete("/api/users/:id", requireOwner, async (request, response) => {
  const userId = request.params.id;
  if (!isValidUserId(userId)) {
    return response.status(400).json({ error: "User ID is invalid." });
  }
  if (userId === String(request.user.user_id)) {
    return response.status(400).json({ error: "You cannot delete your own account while signed in." });
  }

  let client;
  let transactionStarted = false;
  try {
    client = await pool.connect();
    await client.query("BEGIN");
    transactionStarted = true;
    await client.query("SELECT pg_advisory_xact_lock(190773233)");
    const targetResult = await client.query(
      "SELECT user_id, role FROM users WHERE user_id = $1 FOR UPDATE",
      [userId],
    );
    if (!targetResult.rowCount) {
      await client.query("COMMIT");
      transactionStarted = false;
      return response.status(404).json({ error: "User not found." });
    }

    if (targetResult.rows[0].role === "owner") {
      const ownerResult = await client.query(
        "SELECT COUNT(*) AS owner_count FROM users WHERE role = 'owner'",
      );
      if (Number(ownerResult.rows[0].owner_count) <= 1) {
        await client.query("ROLLBACK");
        transactionStarted = false;
        return response.status(409).json({ error: "The last owner cannot be deleted." });
      }
    }

    await client.query("DELETE FROM users WHERE user_id = $1", [userId]);
    await client.query("COMMIT");
    transactionStarted = false;
    response.json({ message: "User deleted." });
  } catch (error) {
    if (client && transactionStarted) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        console.error("Could not roll back user deletion:", rollbackError);
      }
    }
    console.error("Could not delete user:", error);
    response.status(500).json({ error: "Could not delete user." });
  } finally {
    if (client) client.release();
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
    response.setHeader("Cache-Control", "no-store");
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
      .set("Cache-Control", "no-store")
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
    response.setHeader("Cache-Control", "no-store");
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
      .set("Cache-Control", "no-store")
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
      `SELECT apartment_id, apartment_name, apartment_rooms, type, floor, price, unit_status,
              photo_data IS NOT NULL AS has_photo
       FROM apartments ORDER BY apartment_id ASC`,
    );
    response.json(result.rows);
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.get("/api/expenses", requireOwner, async (_request, response) => {
  try {
    const result = await pool.query(
      `SELECT expense.expense_id, expense.description, expense.amount,
              expense.expense_date, expense.created_at,
              receipt.original_filename AS receipt_filename,
              receipt.mime_type AS receipt_mime_type,
              octet_length(receipt.receipt_data) AS receipt_size
       FROM expenses expense
       LEFT JOIN expense_receipts receipt ON receipt.expense_id = expense.expense_id
       ORDER BY expense.expense_date DESC, expense.expense_id DESC`,
    );
    response.json(result.rows);
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.post(
  "/api/expenses/:id/receipt",
  requireOwner,
  express.raw({ type: "*/*", limit: "10mb" }),
  async (request, response) => {
    if (!/^[1-9]\d*$/.test(request.params.id)) {
      return response.status(400).json({ error: "Expense ID must be a positive whole number." });
    }

    const mimeType = request.get("content-type")?.split(";")[0].trim().toLowerCase();
    if (!expenseReceiptTypes.has(mimeType)) {
      return response.status(415).json({ error: "Upload a PDF, JPEG, PNG, or WebP receipt." });
    }
    if (!Buffer.isBuffer(request.body) || !request.body.length) {
      return response.status(400).json({ error: "Choose a receipt file to upload." });
    }
    if (request.body.length > expenseReceiptMaxBytes) {
      return response.status(413).json({ error: "Receipt files must be 10 MB or smaller." });
    }
    if (!hasExpectedExpenseReceiptSignature(mimeType, request.body)) {
      return response.status(415).json({ error: "The receipt contents do not match the selected file type." });
    }

    const requestedFilename =
      typeof request.query.filename === "string" ? request.query.filename : "";
    const filename = requestedFilename
      .replace(/\\/g, "/")
      .split("/")
      .pop()
      .replace(/[\u0000-\u001f\u007f]/g, "")
      .trim();
    if (!filename || filename.length > 255) {
      return response.status(400).json({ error: "Receipt filename is required and must be 255 characters or fewer." });
    }

    try {
      const result = await pool.query(
        `INSERT INTO expense_receipts
           (expense_id, original_filename, mime_type, receipt_data)
         SELECT expense.expense_id, $2, $3, $4
         FROM expenses expense
         WHERE expense.expense_id = $1
         ON CONFLICT (expense_id) DO UPDATE
         SET original_filename = EXCLUDED.original_filename,
             mime_type = EXCLUDED.mime_type,
             receipt_data = EXCLUDED.receipt_data,
             updated_at = NOW()
         RETURNING expense_id, original_filename, mime_type,
                   octet_length(receipt_data) AS file_size`,
        [request.params.id, filename, mimeType, request.body],
      );
      if (!result.rowCount) return response.status(404).json({ error: "Expense not found." });
      response.status(201).json(result.rows[0]);
    } catch (error) {
      handleDatabaseError(error, response);
    }
  },
);

app.get("/api/expenses/:id/receipt", requireOwner, async (request, response) => {
  if (!/^[1-9]\d*$/.test(request.params.id)) {
    return response.status(400).json({ error: "Expense ID must be a positive whole number." });
  }

  try {
    const result = await pool.query(
      `SELECT receipt.original_filename, receipt.mime_type, receipt.receipt_data
       FROM expense_receipts receipt
       JOIN expenses expense ON expense.expense_id = receipt.expense_id
       WHERE expense.expense_id = $1`,
      [request.params.id],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Receipt not found." });
    response
      .set("Cache-Control", "private, no-store")
      .set("X-Content-Type-Options", "nosniff")
      .attachment(result.rows[0].original_filename)
      .type(result.rows[0].mime_type)
      .send(result.rows[0].receipt_data);
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.post("/api/expenses", requireOwner, async (request, response) => {
  const { value, errors } = validateExpense(request.body || {});
  if (errors) return response.status(400).json({ error: errors.join(" ") });

  try {
    const result = await pool.query(
      `INSERT INTO expenses (description, amount, expense_date)
       VALUES ($1, $2, $3)
       RETURNING expense_id, description, amount, expense_date, created_at`,
      [
        value.description,
        value.amount,
        value.expense_date,
      ],
    );
    response.status(201).json(result.rows[0]);
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.put("/api/expenses/:id", requireOwner, async (request, response) => {
  const id = Number(request.params.id);
  if (!Number.isSafeInteger(id) || id < 1) {
    return response.status(400).json({ error: "Expense ID must be a positive whole number." });
  }
  const { value, errors } = validateExpense(request.body || {});
  if (errors) return response.status(400).json({ error: errors.join(" ") });

  try {
    const result = await pool.query(
      `UPDATE expenses
       SET description = $2, amount = $3, expense_date = $4
       WHERE expense_id = $1
       RETURNING expense_id, description, amount, expense_date, created_at`,
      [id, value.description, value.amount, value.expense_date],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Expense not found." });
    response.json(result.rows[0]);
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.delete("/api/expenses/:id", requireOwner, async (request, response) => {
  const id = Number(request.params.id);
  if (!Number.isSafeInteger(id) || id < 1) {
    return response.status(400).json({ error: "Expense ID must be a positive whole number." });
  }

  try {
    const result = await pool.query(
      "DELETE FROM expenses WHERE expense_id = $1 RETURNING expense_id",
      [id],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Expense not found." });
    response.json({ message: "Expense deleted successfully." });
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.post("/api/apartments", requireOwner, async (request, response) => {
  const { value, errors } = validateApartment(request.body || {});
  if (errors) return response.status(400).json({ error: errors.join(" ") });

  try {
    const result = await pool.query(
      `INSERT INTO apartments (apartment_id, apartment_name, apartment_rooms, type, floor, price)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING apartment_id, apartment_name, apartment_rooms, type, floor, price, unit_status`,
      [
        value.apartment_id,
        value.apartment_name,
        value.apartment_rooms,
        value.type,
        value.floor,
        value.price,
      ],
    );
    response.status(201).json(result.rows[0]);
  } catch (error) {
    handleDatabaseError(error, response);
  }
});

app.post(
  "/api/apartments/:id/photo",
  requireOwner,
  express.raw({ type: "*/*", limit: "5mb" }),
  async (request, response) => {
    const id = Number(request.params.id);
    if (!Number.isInteger(id) || id < 1) {
      return response.status(400).json({ error: "Apartment ID must be a positive whole number." });
    }

    const mimeType = request.get("content-type")?.split(";")[0].trim().toLowerCase();
    if (!apartmentPhotoTypes.has(mimeType)) {
      return response.status(415).json({ error: "Use a JPEG, PNG, WebP, or GIF image." });
    }
    if (!Buffer.isBuffer(request.body) || !request.body.length) {
      return response.status(400).json({ error: "Choose a photo to upload." });
    }
    if (request.body.length > apartmentPhotoMaxBytes) {
      return response.status(413).json({ error: "Apartment photos must be 5 MB or smaller." });
    }

    try {
      const result = await pool.query(
        `UPDATE apartments
         SET photo_mime_type = $2, photo_data = $3, updated_at = NOW()
         WHERE apartment_id = $1
         RETURNING apartment_id`,
        [id, mimeType, request.body],
      );
      if (!result.rowCount) {
        return response.status(404).json({ error: "Apartment not found." });
      }
      response.json({ message: "Apartment photo saved." });
    } catch (error) {
      handleDatabaseError(error, response);
    }
  },
);

app.get("/api/apartments/:id/photo", async (request, response) => {
  const id = Number(request.params.id);
  if (!Number.isInteger(id) || id < 1) {
    return response.status(400).json({ error: "Apartment ID must be a positive whole number." });
  }

  try {
    const result = await pool.query(
      `SELECT photo_mime_type, photo_data
       FROM apartments
       WHERE apartment_id = $1 AND photo_data IS NOT NULL`,
      [id],
    );
    if (!result.rowCount) return response.status(404).json({ error: "Apartment photo not found." });
    response
      .set("X-Content-Type-Options", "nosniff")
      .type(result.rows[0].photo_mime_type)
      .send(result.rows[0].photo_data);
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
       SET apartment_name = $2, apartment_rooms = $3, type = $4, floor = $5,
           price = $6, updated_at = NOW()
       WHERE apartment_id = $1
       RETURNING apartment_id, apartment_name, apartment_rooms, type, floor, price, unit_status`,
      [
        id,
        value.apartment_name,
        value.apartment_rooms,
        value.type,
        value.floor,
        value.price,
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
    if (error.code === "23503") {
      return response.status(409).json({
        error: "This apartment cannot be deleted while tenant or expense records are linked to it.",
      });
    }
    handleDatabaseError(error, response);
  }
});

app.use((error, request, response, _next) => {
  if (error.status === 413) {
    const message = request.path.startsWith("/api/videos/")
      ? "Video must be 100 MB or smaller."
      : /^\/api\/expenses\/[1-9]\d*\/receipt$/.test(request.path)
        ? "Receipt files must be 10 MB or smaller."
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
