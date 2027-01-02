
"use strict";

/*
 * HAWARSAWAR API SERVER
 * Version 2.7.0
 *
 * Supabase authentication
 * Role-based access control
 * Secure administrator RPC authentication
 * Administrator bootstrap
 * Role approval and revocation
 * Persistent audit history
 * Integration monitoring
 * Alert draft validation
 *
 * PUBLIC CELL BROADCAST TRANSMISSION:
 * NOT IMPLEMENTED.
 */

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");

const app = express();

const PORT = Number(process.env.PORT || 3000);
const VERSION = "2.7.0";

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_PUBLISHABLE_KEY =
  process.env.SUPABASE_PUBLISHABLE_KEY;
const SUPABASE_SECRET_KEY =
  process.env.SUPABASE_SECRET_KEY;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN;

const ADMIN_USER_IDS = (
  process.env.HAWARSawar_ADMIN_USER_IDS ||
  process.env.HAWARSAWAR_ADMIN_USER_IDS ||
  ""
)
  .split(",")
  .map(value => value.trim())
  .filter(Boolean);

const ADMIN_BOOTSTRAP_SECRET =
  process.env.HAWARSawar_ADMIN_BOOTSTRAP_SECRET ||
  process.env.HAWARSAWAR_ADMIN_BOOTSTRAP_SECRET;

const ALLOWED_ROLES = [
  "admin",
  "operations",
  "government_review",
  "carrier_review"
];

const appStartedAt = new Date().toISOString();

if (
  !SUPABASE_URL ||
  !SUPABASE_PUBLISHABLE_KEY ||
  !SUPABASE_SECRET_KEY ||
  !ALLOWED_ORIGIN
) {
  console.error("Missing required environment variables.");
  process.exit(1);
}

let parsedSupabaseURL;
let parsedAllowedOrigin;

try {
  parsedSupabaseURL = new URL(SUPABASE_URL);
  parsedAllowedOrigin = new URL(ALLOWED_ORIGIN);

  if (
    parsedSupabaseURL.protocol !== "https:" ||
    parsedAllowedOrigin.protocol !== "https:"
  ) {
    throw new Error("HTTPS required.");
  }
} catch {
  console.error("Invalid Supabase URL or allowed origin.");
  process.exit(1);
}

if (
  ADMIN_USER_IDS.some(id => !isUUID(id))
) {
  console.error("Administrator allowlist contains an invalid UUID.");
  process.exit(1);
}

app.disable("x-powered-by");

app.use(helmet());

app.use(cors({
  origin: ALLOWED_ORIGIN,
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: [
    "Content-Type",
    "Authorization",
    "Accept",
    "apikey",
    "x-admin-bootstrap-secret"
  ]
}));

app.use(express.json({
  limit: "32kb"
}));

const generalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

const authenticationLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

const administratorLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: "draft-8",
  legacyHeaders: false
});

app.use(generalLimiter);

function sendError(res, status, message) {
  return res.status(status).json({
    success: false,
    error: message,
    version: VERSION
  });
}

function isUUID(value) {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function safeError(error) {
  console.error("Internal error:", error.message);

  return {
    success: false,
    error: "The requested operation could not be completed.",
    version: VERSION
  };
}

/*
 * SERVICE-ROLE REQUEST
 *
 * For server-side database reads only.
 * Never use this helper for user-authorised RPCs.
 */

async function supabaseRequest(path, options = {}) {
  const response = await fetch(
    `${SUPABASE_URL}${path}`,
    {
      ...options,
      headers: {
        "apikey": SUPABASE_SECRET_KEY,
        "Authorization": `Bearer ${SUPABASE_SECRET_KEY}`,
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    }
  );

  const body = await response.text();

  let data;

  try {
    data = body ? JSON.parse(body) : null;
  } catch {
    data = { message: "Invalid database response" };
  }

  if (!response.ok) {
    const error = new Error(
      data?.message || data?.error || "Database request failed"
    );

    error.status = response.status;
    throw error;
  }

  return data;
}

/*
 * USER-AUTHENTICATED REQUEST
 *
 * Uses the signed-in user's access token.
 * Supabase can therefore resolve auth.uid()
 * inside SECURITY DEFINER RPC functions.
 */

async function supabaseUserRequest(path, token, options = {}) {
  const response = await fetch(
    `${SUPABASE_URL}${path}`,
    {
      ...options,
      headers: {
        "apikey": SUPABASE_PUBLISHABLE_KEY,
        "Authorization": `Bearer ${token}`,
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    }
  );

  const body = await response.text();

  let data;

  try {
    data = body ? JSON.parse(body) : null;
  } catch {
    data = { message: "Invalid database response" };
  }

  if (!response.ok) {
    const error = new Error(
      data?.message || data?.error || "Authenticated database request failed"
    );

    error.status = response.status;
    throw error;
  }

  return data;
}

/* AUTHENTICATION */

async function verifyAccessToken(token) {
  const response = await fetch(
    `${SUPABASE_URL}/auth/v1/user`,
    {
      method: "GET",
      headers: {
        "apikey": SUPABASE_PUBLISHABLE_KEY,
        "Authorization": `Bearer ${token}`
      }
    }
  );

  if (!response.ok) {
    return null;
  }

  const user = await response.json();

  if (!isUUID(user.id)) {
    return null;
  }

  return user;
}

async function getUserRoles(userId) {
  const rows = await supabaseRequest(
    `/rest/v1/hawarsawar_roles` +
    `?user_id=eq.${encodeURIComponent(userId)}` +
    `&select=role,assigned_by`
  );

  if (!Array.isArray(rows)) {
    return [];
  }

  return rows
    .filter(row =>
      ALLOWED_ROLES.includes(row.role) &&
      row.assigned_by !== null
    )
    .map(row => row.role);
}

async function requireAuthentication(req, res, next) {
  try {
    const authorization =
      req.headers.authorization || "";

    if (!authorization.startsWith("Bearer ")) {
      return sendError(res, 401, "Authentication required.");
    }

    const token = authorization.slice(7).trim();

    if (!token) {
      return sendError(res, 401, "Invalid session.");
    }

    const user = await verifyAccessToken(token);

    if (!user) {
      return sendError(
        res,
        401,
        "Session is invalid or expired."
      );
    }

    req.user = user;
    req.accessToken = token;
    req.userRoles = await getUserRoles(user.id);

    return next();

  } catch (error) {
    console.error("Authentication error:", error.message);

    return sendError(
      res,
      503,
      "Authentication service unavailable."
    );
  }
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.userRoles?.includes(role)) {
      return sendError(
        res,
        403,
        "Required workspace permission is missing."
      );
    }

    return next();
  };
}

function requireAdministrator(req, res, next) {
  if (!req.userRoles?.includes("admin")) {
    return sendError(
      res,
      403,
      "Administrator permission required."
    );
  }

  return next();
}

function verifyBootstrapSecret(suppliedSecret) {
  if (
    typeof suppliedSecret !== "string" ||
    typeof ADMIN_BOOTSTRAP_SECRET !== "string"
  ) {
    return false;
  }

  const supplied = Buffer.from(suppliedSecret, "utf8");
  const expected = Buffer.from(ADMIN_BOOTSTRAP_SECRET, "utf8");

  if (supplied.length !== expected.length) {
    return false;
  }

  return crypto.timingSafeEqual(supplied, expected);
}

/* PUBLIC HEALTH */

app.get("/", (req, res) => {
  res.json({
    name: "HawarSawar API",
    version: VERSION,
    status: "online",
    transmission: "disabled"
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    status: "online",
    version: VERSION,
    startedAt: appStartedAt,
    transmissionEnabled: false
  });
});

/* INTEGRATION STATUS */

app.get("/api/integrations", (req, res) => {
  res.json({
    success: true,
    version: VERSION,
    integrations: {
      government: {
        authorised: false,
        status: "pending"
      },
      carrier: {
        authorised: false,
        status: "pending"
      },
      cellular: {
        connected: false,
        status: "not_connected"
      },
      imei: {
        collectionEnabled: false
      },
      esim: {
        connected: false
      },
      cellBroadcast: {
        connected: false,
        authorised: false,
        transmissionEnabled: false
      }
    }
  });
});

app.get("/api/internal/status", (req, res) => {
  res.json({
    success: true,
    status: "internal monitoring available",
    version: VERSION
  });
});

app.get("/api/government/status", (req, res) => {
  res.json({
    authorised: false,
    status: "government approval pending"
  });
});

app.get("/api/vodafone/status", (req, res) => {
  res.json({
    authorised: false,
    status: "carrier approval pending"
  });
});

app.get("/api/cellular/status", (req, res) => {
  res.json({
    connected: false,
    status: "not connected",
    transmissionEnabled: false
  });
});

/* AUTHENTICATION ENDPOINTS */

function sendCurrentUser(req, res) {
  return res.json({
    success: true,
    user: {
      id: req.user.id,
      email: req.user.email || null
    },
    roles: req.userRoles,
    version: VERSION
  });
}

app.post(
  "/api/auth/me",
  authenticationLimiter,
  requireAuthentication,
  sendCurrentUser
);

app.get(
  "/api/auth/me",
  requireAuthentication,
  sendCurrentUser
);

app.get(
  "/api/auth/roles",
  requireAuthentication,
  (req, res) => {
    res.json({
      success: true,
      roles: req.userRoles,
      version: VERSION
    });
  }
);

/* WORKSPACES */

app.get(
  "/api/workspace",
  requireAuthentication,
  (req, res) => {
    res.json({
      success: true,
      user: req.user.id,
      roles: req.userRoles,
      version: VERSION
    });
  }
);

app.get(
  "/api/workspace/operations",
  requireAuthentication,
  requireRole("operations"),
  (req, res) => {
    res.json({
      success: true,
      workspace: "operations",
      status: "available"
    });
  }
);

app.get(
  "/api/workspace/government",
  requireAuthentication,
  requireRole("government_review"),
  (req, res) => {
    res.json({
      success: true,
      workspace: "government_review",
      status: "available"
    });
  }
);

app.get(
  "/api/workspace/carrier",
  requireAuthentication,
  requireRole("carrier_review"),
  (req, res) => {
    res.json({
      success: true,
      workspace: "carrier_review",
      status: "available"
    });
  }
);

/* ADMINISTRATOR STATUS */

app.get(
  "/api/admin/status",
  requireAuthentication,
  requireAdministrator,
  async (req, res) => {
    try {
      const state = await supabaseRequest(
        "/rest/v1/hawarsawar_admin_bootstrap_state" +
        "?singleton=eq.true&select=completed_at,completed_by"
      );

      return res.json({
        success: true,
        administrator: true,
        bootstrapCompleted: Boolean(state?.[0]?.completed_at),
        version: VERSION
      });

    } catch (error) {
      return res.status(503).json(safeError(error));
    }
  }
);

/*
 * INITIAL ADMINISTRATOR BOOTSTRAP
 *
 * Requires:
 * - Verified Supabase session.
 * - Server-side administrator allowlist.
 * - Bootstrap secret stored only in Render.
 * - Database-side administrator allowlist.
 * - One-time database bootstrap function.
 *
 * This endpoint must not be called until the
 * database function and adult-supervised setup
 * have been reviewed.
 */

app.post(
  "/api/admin/bootstrap",
  administratorLimiter,
  requireAuthentication,
  async (req, res) => {
    try {
      if (!ADMIN_BOOTSTRAP_SECRET) {
        return sendError(
          res,
          503,
          "Administrator bootstrap is not configured."
        );
      }

      const suppliedSecret =
        req.headers["x-admin-bootstrap-secret"];

      if (!verifyBootstrapSecret(suppliedSecret)) {
        return sendError(res, 403, "Bootstrap denied.");
      }

      if (!ADMIN_USER_IDS.includes(req.user.id)) {
        return sendError(
          res,
          403,
          "Account is not on the administrator allowlist."
        );
      }

      /*
       * No p_actor or p_target parameters.
       * The database obtains the actor using auth.uid().
       */

      await supabaseUserRequest(
        "/rest/v1/rpc/hawarsawar_admin_bootstrap",
        req.accessToken,
        {
          method: "POST",
          body: JSON.stringify({})
        }
      );

      return res.json({
        success: true,
        message: "Bootstrap function completed.",
        version: VERSION
      });

    } catch (error) {
      console.error("Bootstrap failed:", error.message);

      return sendError(
        res,
        409,
        "Bootstrap could not be completed."
      );
    }
  }
);

/* ADMIN ROLE MANAGEMENT */

async function changeRole(req, res, action) {
  try {
    const { targetUserId, role } = req.body || {};

    if (
      !isUUID(targetUserId) ||
      !ALLOWED_ROLES.includes(role)
    ) {
      return sendError(
        res,
        400,
        "Invalid target user or role."
      );
    }

    if (targetUserId === req.user.id) {
      return sendError(
        res,
        403,
        "Self-directed role changes are not permitted."
      );
    }

    await supabaseUserRequest(
      "/rest/v1/rpc/hawarsawar_admin_change_role",
      req.accessToken,
      {
        method: "POST",
        body: JSON.stringify({
          p_target: targetUserId,
          p_role: role,
          p_action: action
        })
      }
    );

    return res.json({
      success: true,
      message:
        action === "approved"
          ? "Role approval recorded."
          : "Role revocation recorded.",
      version: VERSION
    });

  } catch (error) {
    console.error("Role change failed:", error.message);

    return sendError(
      res,
      409,
      "The role change could not be completed."
    );
  }
}

app.post(
  "/api/admin/roles/approve",
  administratorLimiter,
  requireAuthentication,
  requireAdministrator,
  (req, res) => changeRole(req, res, "approved")
);

app.post(
  "/api/admin/roles/revoke",
  administratorLimiter,
  requireAuthentication,
  requireAdministrator,
  (req, res) => changeRole(req, res, "revoked")
);

/* AUDIT HISTORY */

app.get(
  "/api/admin/audit",
  requireAuthentication,
  requireAdministrator,
  async (req, res) => {
    try {
      const records = await supabaseRequest(
        "/rest/v1/hawarsawar_role_audit" +
        "?select=id,actor_user_id,target_user_id,role,action,created_at" +
        "&order=created_at.desc&limit=100"
      );

      return res.json({
        success: true,
        records,
        version: VERSION
      });

    } catch (error) {
      return res.status(503).json(safeError(error));
    }
  }
);

/* ALERT DRAFT VALIDATION ONLY */

app.post(
  "/api/alerts/validate",
  requireAuthentication,
  requireRole("operations"),
  (req, res) => {
    const { title, message, language } = req.body || {};

    if (
      typeof title !== "string" ||
      typeof message !== "string" ||
      typeof language !== "string"
    ) {
      return sendError(
        res,
        400,
        "Invalid alert draft fields."
      );
    }

    if (
      title.length < 1 ||
      title.length > 150 ||
      message.length < 1 ||
      message.length > 2000 ||
      !["en", "ar"].includes(language)
    ) {
      return sendError(
        res,
        400,
        "Alert draft validation failed."
      );
    }

    return res.json({
      success: true,
      validated: true,
      stored: false,
      transmitted: false,
      message: "Draft validation only. No alert was issued.",
      version: VERSION
    });
  }
);

/* UNKNOWN ROUTES */

app.use((req, res) => {
  return sendError(res, 404, "Endpoint not found.");
});

/* ERROR HANDLER */

app.use((error, req, res, next) => {
  console.error("Server error:", error.message);

  if (res.headersSent) {
    return next(error);
  }

  return sendError(
    res,
    500,
    "Internal server error."
  );
});

/* START SERVER */

app.listen(PORT, "0.0.0.0", () => {
  console.log(
    `HawarSawar API v${VERSION} listening on port ${PORT}`
  );

  console.log(
    "Public Cell Broadcast transmission: DISABLED"
  );
});
