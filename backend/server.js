
"use strict";

/*
 * HAWARSAWAR API SERVER
 * Version 2.3.0
 *
 * Authentication, administrator-approved roles,
 * cellular integration status and persistent audit history.
 *
 * Public Cell Broadcast transmission is NOT implemented.
 */

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();

const PORT = process.env.PORT || 3000;
const VERSION = "2.4.0";

const SUPABASE_URL = (
  process.env.SUPABASE_URL ||
  "https://hpoiqkjwljlfmcdxctge.supabase.co"
).replace(/\/$/, "");

const SUPABASE_PUBLISHABLE_KEY =
  process.env.SUPABASE_PUBLISHABLE_KEY;

const SUPABASE_SECRET_KEY =
  process.env.SUPABASE_SECRET_KEY;

const allowedOrigins = [
  "https://hawarsawar2-1.onrender.com",
  ...(process.env.ALLOWED_ORIGIN || "")
    .split(",")
    .map(value => value.trim())
    .filter(Boolean)
];

app.disable("x-powered-by");

app.use(helmet());

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    return callback(new Error("Origin not authorised."));
  },
  methods: ["GET", "POST", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));

app.use(express.json({ limit: "20kb" }));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: "draft-8",
  legacyHeaders: false
}));

function configurationStatus() {
  return {
    supabaseUrl: Boolean(SUPABASE_URL),
    publishableKey: Boolean(SUPABASE_PUBLISHABLE_KEY),
    secretKey: Boolean(SUPABASE_SECRET_KEY)
  };
}

function requireSupabaseConfiguration() {
  if (!SUPABASE_PUBLISHABLE_KEY || !SUPABASE_SECRET_KEY) {
    throw new Error("Supabase backend configuration is incomplete.");
  }
}

async function supabaseRequest(path, options = {}) {
  requireSupabaseConfiguration();

  const response = await fetch(`${SUPABASE_URL}${path}`, {
    method: options.method || "GET",
    headers: {
      "apikey": SUPABASE_SECRET_KEY,
      "Authorization": `Bearer ${SUPABASE_SECRET_KEY}`,
      "Content-Type": "application/json",
      ...(options.headers || {})
    },
    body: options.body
      ? JSON.stringify(options.body)
      : undefined,
    signal: AbortSignal.timeout(15000)
  });

  const bodyText = await response.text();

  let data = null;

  try {
    data = bodyText ? JSON.parse(bodyText) : null;
  } catch {
    data = bodyText;
  }

  if (!response.ok) {
    const error = new Error("Supabase request failed.");
    error.status = response.status;
    throw error;
  }

  return data;
}

/* ==========================================
   AUTHENTICATION
   ========================================== */

async function verifySupabaseToken(token) {
  if (!SUPABASE_PUBLISHABLE_KEY) {
    throw new Error("Supabase publishable key is not configured.");
  }

  const response = await fetch(
    `${SUPABASE_URL}/auth/v1/user`,
    {
      method: "GET",
      headers: {
        "apikey": SUPABASE_PUBLISHABLE_KEY,
        "Authorization": `Bearer ${token}`
      },
      signal: AbortSignal.timeout(15000)
    }
  );

  if (!response.ok) {
    return null;
  }

  return await response.json();
}

async function requireAuthentication(req, res, next) {
  try {
    const header = req.headers.authorization || "";

    if (!header.startsWith("Bearer ")) {
      return res.status(401).json({
        success: false,
        message: "Authentication required."
      });
    }

    const token = header.slice(7).trim();

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Authentication token missing."
      });
    }

    const user = await verifySupabaseToken(token);

    if (!user || !user.id) {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired session."
      });
    }

    req.user = {
      id: user.id,
      email: user.email || null
    };

    req.accessToken = token;

    next();
  } catch (error) {
    console.error("Authentication error:", error.message);

    res.status(503).json({
      success: false,
      message: "Authentication service temporarily unavailable."
    });
  }
}

/* ==========================================
   AUTHORISED ROLE LOOKUP
   ========================================== */

const ALLOWED_ROLES = [
  "admin",
  "operations",
  "government_review",
  "carrier_review"
];

async function getUserRoles(userId) {
  if (!userId) return [];

  const params = new URLSearchParams({
    select: "role,assigned_by",
    user_id: `eq.${userId}`,
    role: `in.(${ALLOWED_ROLES.join(",")})`,
    assigned_by: "not.is.null"
  });

  const records = await supabaseRequest(
    `/rest/v1/hawarsawar_roles?${params.toString()}`
  );

  if (!Array.isArray(records)) {
    return [];
  }

  return records
    .filter(record =>
      ALLOWED_ROLES.includes(record.role) &&
      record.assigned_by !== null
    )
    .map(record => record.role);
}

function requireRole(requiredRole) {
  return async function (req, res, next) {
    try {
      const roles = await getUserRoles(req.user.id);

      req.user.roles = roles;

      if (!roles.includes(requiredRole)) {
        return res.status(403).json({
          success: false,
          message: "Authorised workspace role required.",
          roles
        });
      }

      next();
    } catch (error) {
      console.error("Role lookup error:", error.message);

      res.status(503).json({
        success: false,
        message: "Unable to verify workspace permissions."
      });
    }
  };
}

/* ==========================================
   CELLULAR STATUS
   ========================================== */

const cellularIntegration = {
  platform: "HawarSawar",
  integrationVersion: "1.0",

  deviceIdentification: {
    status: "not_collected",
    imeiCollection: false,
    explanation:
      "HawarSawar does not collect or access device IMEI numbers."
  },

  esim: {
    status: "not_connected",
    explanation:
      "An eSIM subscription is managed by the device and its mobile carrier."
  },

  government: {
    status: "pending",
    authorised: false
  },

  carrier: {
    provider: "Vodafone Qatar",
    status: "pending",
    authorised: false
  },

  cellBroadcast: {
    status: "not_connected",
    authorised: false,
    transmissionEnabled: false
  },

  publicTransmission: {
    enabled: false,
    permitted: false,
    explanation:
      "Public Cell Broadcast requires formal government and carrier authorisation."
  }
};

/* ==========================================
   DATABASE READ HELPERS
   ========================================== */

async function getCellularIntegrationRecords() {
  const params = new URLSearchParams({
    select:
      "id,integration_name,provider,approval_status,connection_status,authorised,transmission_enabled,created_at,updated_at",
    order: "created_at.desc"
  });

  return await supabaseRequest(
    `/rest/v1/hawarsawar_cellular_integrations?${params.toString()}`
  );
}

async function getCellularAuditRecords() {
  const params = new URLSearchParams({
    select:
      "id,integration_name,operation,previous_record,new_record,changed_at,changed_by",
    order: "changed_at.desc",
    limit: "100"
  });

  return await supabaseRequest(
    `/rest/v1/hawarsawar_cellular_audit?${params.toString()}`
  );
}

/* ==========================================
   GENERAL ROUTES
   ========================================== */

app.get("/", (req, res) => {
  res.json({
    success: true,
    platform: "HawarSawar",
    version: VERSION,
    status: "online",
    message: "HawarSawar API server is running."
  });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    platform: "HawarSawar",
    version: VERSION,
    status: "healthy",
    configuration: configurationStatus(),
    timestamp: new Date().toISOString()
  });
});

app.get("/api/integrations", (req, res) => {
  res.json({
    success: true,
    integrations: cellularIntegration
  });
});

app.get("/api/internal/status", (req, res) => {
  res.json({
    success: true,
    platform: "HawarSawar",
    internalStatus: "online",
    version: VERSION
  });
});

app.get("/api/government/status", (req, res) => {
  res.json({
    success: true,
    government: cellularIntegration.government
  });
});

app.get("/api/vodafone/status", (req, res) => {
  res.json({
    success: true,
    carrier: cellularIntegration.carrier
  });
});

app.get("/api/cellular/status", (req, res) => {
  res.json({
    success: true,
    cellular: cellularIntegration
  });
});

/* ==========================================
   AUTHENTICATED USER ROUTES
   ========================================== */

app.get(
  "/api/auth/me",
  requireAuthentication,
  async (req, res) => {
    try {
      const roles = await getUserRoles(req.user.id);

      res.json({
        success: true,
        user: req.user,
        roles,
        workspaceAccess: roles.length > 0
      });
    } catch (error) {
      console.error("User role request failed:", error.message);

      res.status(503).json({
        success: false,
        message: "Unable to load workspace roles."
      });
    }
  }
);

app.get(
  "/api/auth/roles",
  requireAuthentication,
  async (req, res) => {
    try {
      const roles = await getUserRoles(req.user.id);

      res.json({
        success: true,
        roles
      });
    } catch (error) {
      res.status(503).json({
        success: false,
        message: "Unable to load roles."
      });
    }
  }
);

app.get(
  "/api/cellular/device",
  requireAuthentication,
  (req, res) => {
    res.json({
      success: true,
      deviceIdentification:
        cellularIntegration.deviceIdentification,
      esim: cellularIntegration.esim
    });
  }
);

/* ==========================================
   ROLE-PROTECTED WORKSPACES
   ========================================== */

app.get(
  "/api/cellular/government",
  requireAuthentication,
  requireRole("government_review"),
  (req, res) => {
    res.json({
      success: true,
      government: cellularIntegration.government
    });
  }
);

app.get(
  "/api/cellular/carrier",
  requireAuthentication,
  requireRole("carrier_review"),
  (req, res) => {
    res.json({
      success: true,
      carrier: cellularIntegration.carrier
    });
  }
);

app.get(
  "/api/cellular/broadcast",
  requireAuthentication,
  requireRole("operations"),
  (req, res) => {
    res.json({
      success: true,
      publicTransmissionEnabled: false,
      cellBroadcast: cellularIntegration.cellBroadcast,
      message:
        "This endpoint provides status only. It cannot transmit public alerts."
    });
  }
);

app.get(
  "/api/secure/internal/status",
  requireAuthentication,
  requireRole("operations"),
  (req, res) => {
    res.json({
      success: true,
      internalStatus: "online",
      roles: req.user.roles
    });
  }
);

app.get(
  "/api/secure/government/status",
  requireAuthentication,
  requireRole("government_review"),
  (req, res) => {
    res.json({
      success: true,
      government: cellularIntegration.government
    });
  }
);

app.get(
  "/api/secure/vodafone/status",
  requireAuthentication,
  requireRole("carrier_review"),
  (req, res) => {
    res.json({
      success: true,
      carrier: cellularIntegration.carrier
    });
  }
);

/* ==========================================
   PERSISTENT CELLULAR RECORDS
   ========================================== */

app.get(
  "/api/cellular/records",
  requireAuthentication,
  requireRole("operations"),
  async (req, res) => {
    try {
      const records = await getCellularIntegrationRecords();

      res.json({
        success: true,
        source: "supabase",
        persistent: true,
        recordCount: records.length,
        records
      });
    } catch (error) {
      console.error("Cellular records error:", error.message);

      res.status(503).json({
        success: false,
        message: "Unable to retrieve cellular records."
      });
    }
  }
);

app.get(
  "/api/cellular/audit",
  requireAuthentication,
  requireRole("operations"),
  async (req, res) => {
    try {
      const records = await getCellularAuditRecords();

      res.json({
        success: true,
        source: "supabase",
        persistent: true,
        recordCount: records.length,
        records
      });
    } catch (error) {
      console.error("Cellular audit error:", error.message);

      res.status(503).json({
        success: false,
        message: "Unable to retrieve persistent audit history."
      });
    }
  }
);

/* ==========================================
   ALERT VALIDATION ONLY
   ========================================== */

function validateAlertDraft(body) {
  const title = String(body.title || "").trim();
  const message = String(body.message || "").trim();

  if (!title || !message) {
    return {
      valid: false,
      message: "A title and message are required."
    };
  }

  if (title.length > 120 || message.length > 2000) {
    return {
      valid: false,
      message: "The draft exceeds the permitted text length."
    };
  }

  return {
    valid: true,
    title,
    message
  };
}

app.post("/api/alerts/validate", (req, res) => {
  const result = validateAlertDraft(req.body || {});

  res.status(result.valid ? 200 : 400).json({
    success: result.valid,
    validationOnly: true,
    transmissionEnabled: false,
    ...result
  });
});

app.post(
  "/api/secure/alerts/validate",
  requireAuthentication,
  requireRole("operations"),
  (req, res) => {
    const result = validateAlertDraft(req.body || {});

    res.status(result.valid ? 200 : 400).json({
      success: result.valid,
      validationOnly: true,
      transmissionEnabled: false,
      ...result
    });
  }
);

/* ==========================================
   404 AND ERROR HANDLING
   ========================================== */

app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: "API endpoint not found."
  });
});

app.use((error, req, res, next) => {
  console.error("Server error:", error.message);

  res.status(500).json({
    success: false,
    message: "An internal server error occurred."
  });
});

/* ==========================================
   START SERVER
   ========================================== */

app.listen(PORT, () => {
  console.log("-----------------------------------");
  console.log("HAWARSAWAR API SERVER");
  console.log("Version:", VERSION);
  console.log("Port:", PORT);
  console.log("Environment:", process.env.NODE_ENV || "development");
  console.log("Supabase URL configured:", Boolean(SUPABASE_URL));
  console.log("Publishable key configured:", Boolean(SUPABASE_PUBLISHABLE_KEY));
  console.log("Secret key configured:", Boolean(SUPABASE_SECRET_KEY));
  console.log("Public Cell Broadcast: DISABLED");
  console.log("-----------------------------------");
});
