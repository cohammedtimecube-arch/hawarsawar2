
"use strict";

/* ==========================================
   HAWARSAWAR API SERVER
   Internal Coordination Platform
   Version 2.2
   Authentication, Roles & Cellular Database
   ========================================== */

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
const PORT = process.env.PORT || 3000;

/* ==========================================
   SUPABASE CONFIGURATION
   ========================================== */

const SUPABASE_URL =
    process.env.SUPABASE_URL ||
    "https://hpoiqkjwljlfmcdxctge.supabase.co";

const SUPABASE_PUBLISHABLE_KEY =
    process.env.SUPABASE_PUBLISHABLE_KEY;

const SUPABASE_SECRET_KEY =
    process.env.SUPABASE_SECRET_KEY;

/* ==========================================
   CORS CONFIGURATION
   ========================================== */

const allowedOrigins = [
    "https://hawarsawar2-1.onrender.com",

    ...String(process.env.ALLOWED_ORIGIN || "")
        .split(",")
        .map(origin => origin.trim())
        .filter(Boolean)
];

/* ==========================================
   SECURITY AND MIDDLEWARE
   ========================================== */

app.disable("x-powered-by");

app.use(helmet());

app.use(cors({
    origin(origin, callback) {
        if (!origin) {
            return callback(null, true);
        }

        if (allowedOrigins.includes(origin)) {
            return callback(null, true);
        }

        return callback(
            new Error("Origin not allowed by CORS.")
        );
    }
}));

app.use(express.json({
    limit: "20kb"
}));

app.use("/api", rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 100,
    standardHeaders: "draft-8",
    legacyHeaders: false
}));

/* ==========================================
   CHECK SERVER REQUIREMENTS
   ========================================== */

if (typeof fetch !== "function") {
    throw new Error(
        "Node.js 18 or newer is required for fetch."
    );
}

/* ==========================================
   SUPABASE AUTHENTICATION
   ========================================== */

async function verifySupabaseToken(token) {
    const response = await fetch(
        `${SUPABASE_URL}/auth/v1/user`,
        {
            method: "GET",
            headers: {
                "apikey": SUPABASE_PUBLISHABLE_KEY,
                "Authorization": `Bearer ${token}`,
                "Accept": "application/json"
            },
            signal: AbortSignal.timeout(10000)
        }
    );

    if (!response.ok) {
        return null;
    }

    const user = await response.json();

    if (!user || !user.id || !user.email) {
        return null;
    }

    return user;
}

/* ==========================================
   AUTHENTICATION MIDDLEWARE
   ========================================== */

async function requireAuthentication(req, res, next) {
    try {
        const authorization =
            req.headers.authorization || "";

        const match = authorization.match(/^Bearer\s+(.+)$/i);

        if (!match) {
            return res.status(401).json({
                success: false,
                message: "Authentication required."
            });
        }

        const token = match[1].trim();

        if (!token || token.length > 10000) {
            return res.status(401).json({
                success: false,
                message: "Invalid access token."
            });
        }

        const user = await verifySupabaseToken(token);

        if (!user) {
            return res.status(401).json({
                success: false,
                message: "Invalid or expired session."
            });
        }

        req.user = {
            id: user.id,
            email: user.email
        };

        req.accessToken = token;

        next();

    } catch (error) {
        console.error(
            "Authentication error:",
            error.message
        );

        return res.status(503).json({
            success: false,
            message:
                "Authentication service temporarily unavailable."
        });
    }
}

/* ==========================================
   DATABASE ROLE LOOKUP
   ========================================== */

async function getUserRoles(userId, accessToken) {
    const query = new URLSearchParams({
        select: "role",
        user_id: `eq.${userId}`
    });

    const response = await fetch(
        `${SUPABASE_URL}/rest/v1/hawarsawar_roles?${query}`,
        {
            method: "GET",
            headers: {
                "apikey": SUPABASE_PUBLISHABLE_KEY,
                "Authorization": `Bearer ${accessToken}`,
                "Accept": "application/json"
            },
            signal: AbortSignal.timeout(10000)
        }
    );

    if (!response.ok) {
        throw new Error(
            "Could not retrieve assigned roles."
        );
    }

    const records = await response.json();

    if (!Array.isArray(records)) {
        throw new Error("Invalid role response.");
    }

    return records
        .map(record => record.role)
        .filter(role => [
            "operations",
            "government_review",
            "carrier_review"
        ].includes(role));
}

/* ==========================================
   SUPABASE CELLULAR DATABASE CONNECTION
   Server-side secret key only
   ========================================== */

async function getCellularIntegrationRecords() {
    if (!SUPABASE_SECRET_KEY) {
        throw new Error(
            "Supabase secret key is not configured."
        );
    }

    const query = new URLSearchParams({
        select: [
            "id",
            "integration_name",
            "provider",
            "approval_status",
            "connection_status",
            "authorised",
            "transmission_enabled",
            "created_at",
            "updated_at"
        ].join(","),
        order: "integration_name.asc"
    });

    const response = await fetch(
        `${SUPABASE_URL}/rest/v1/hawarsawar_cellular_integrations?${query}`,
        {
            method: "GET",
            headers: {
                "apikey": SUPABASE_SECRET_KEY,
                "Authorization": `Bearer ${SUPABASE_SECRET_KEY}`,
                "Accept": "application/json"
            },
            signal: AbortSignal.timeout(10000)
        }
    );

    if (!response.ok) {
        const errorText = await response.text();

        console.error(
            "Supabase cellular database HTTP status:",
            response.status,
            errorText.slice(0, 500)
        );

        throw new Error(
            `Cellular database request failed: HTTP ${response.status}.`
        );
    }

    const records = await response.json();

    if (!Array.isArray(records)) {
        throw new Error(
            "Invalid cellular integration database response."
        );
    }

    return records;
}

/* ==========================================
   ROLE AUTHORISATION MIDDLEWARE
   ========================================== */

function requireRole(requiredRole) {
    return async function (req, res, next) {
        try {
            const roles = await getUserRoles(
                req.user.id,
                req.accessToken
            );

            if (!roles.includes(requiredRole)) {
                return res.status(403).json({
                    success: false,
                    message:
                        "You do not have permission for this operation.",
                    requiredRole
                });
            }

            req.userRoles = roles;

            next();

        } catch (error) {
            console.error(
                "Role verification error:",
                error.message
            );

            return res.status(503).json({
                success: false,
                message: "Role verification unavailable."
            });
        }
    };
}

/* ==========================================
   CELLULAR INTEGRATION STATUS
   Informational configuration only.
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
        status: "pending_authorisation",
        approved: false,
        connected: false
    },

    carrier: {
        provider: "Vodafone Qatar",
        status: "pending_official_api_access",
        approved: false,
        connected: false
    },

    cellBroadcast: {
        status: "not_connected",
        authorised: false,
        transmissionEnabled: false,
        explanation:
            "Official Cell Broadcast requires authorised government and telecom infrastructure."
    },

    publicTransmission: {
        enabled: false,
        permitted: false
    }
};

/* ==========================================
   HOME ROUTE
   ========================================== */

app.get("/", (req, res) => {
    res.json({
        success: true,
        service: "HawarSawar API",
        message: "Backend is running.",
        version: "2.2.0"
    });
});

/* ==========================================
   HEALTH CHECK
   ========================================== */

app.get("/api/health", (req, res) => {
    res.json({
        success: true,
        service: "HawarSawar API",
        status: "online",
        timestamp: new Date().toISOString()
    });
});

/* ==========================================
   INTEGRATION STATUS
   ========================================== */

app.get("/api/integrations", (req, res) => {
    res.json({
        success: true,
        integrations: {
            internal: "available",
            government: "pending_authorisation",
            vodafone: "pending_official_api_access",
            cellular: "status_only",
            cellBroadcast: "not_connected"
        }
    });
});

/* ==========================================
   PUBLIC PARTY STATUS
   ========================================== */

app.get("/api/internal/status", (req, res) => {
    res.json({
        success: true,
        party: "HawarSawar Operations",
        status: "available"
    });
});

app.get("/api/government/status", (req, res) => {
    res.json({
        success: true,
        party: "Government Authority",
        status: "pending_authorisation",
        connected: false
    });
});

app.get("/api/vodafone/status", (req, res) => {
    res.json({
        success: true,
        party: "Vodafone Qatar",
        status: "pending_official_api_access",
        connected: false
    });
});

/* ==========================================
   CELLULAR STATUS ENDPOINTS
   ========================================== */

/* General integration overview */

app.get(
    "/api/cellular/status",
    (req, res) => {
        res.json({
            success: true,
            timestamp: new Date().toISOString(),
            cellular: cellularIntegration
        });
    }
);

/* Device integration information */

app.get(
    "/api/cellular/device",
    requireAuthentication,
    (req, res) => {
        res.json({
            success: true,
            deviceIntegration: {
                status: "information_only",
                imeiCollected: false,
                phoneNumberCollected: false,
                simInformationCollected: false,
                esimManagement: false,
                explanation:
                    "This endpoint does not access private device identifiers or manage SIM/eSIM profiles."
            }
        });
    }
);

/* Government review */

app.get(
    "/api/cellular/government",
    requireAuthentication,
    requireRole("government_review"),
    (req, res) => {
        res.json({
            success: true,
            review: "government",
            status:
                cellularIntegration.government.status,
            approved: false,
            connected: false,
            officialApprovalRecorded: false,
            message:
                "Government integration remains pending formal authorisation."
        });
    }
);

/* Carrier review */

app.get(
    "/api/cellular/carrier",
    requireAuthentication,
    requireRole("carrier_review"),
    (req, res) => {
        res.json({
            success: true,
            review: "carrier",
            provider: "Vodafone Qatar",
            status:
                cellularIntegration.carrier.status,
            approved: false,
            connected: false,
            officialApiAccess: false,
            message:
                "Carrier integration remains pending official API access."
        });
    }
);

/* Cell Broadcast status */

app.get(
    "/api/cellular/broadcast",
    requireAuthentication,
    requireRole("operations"),
    (req, res) => {
        res.json({
            success: true,
            service: "Cell Broadcast integration",
            status: "not_connected",
            authorised: false,
            transmissionEnabled: false,
            publicTransmission: false,
            message:
                "No Cell Broadcast transmission is available through this API."
        });
    }
);

/* Integration status summary */

app.get(
    "/api/cellular/audit",
    requireAuthentication,
    requireRole("operations"),
    (req, res) => {
        res.json({
            success: true,
            recordType: "integration_status_summary",
            persistentAuditLog: false,
            timestamp: new Date().toISOString(),
            records: [
                {
                    component: "Device identification",
                    status: "not_collected"
                },
                {
                    component: "eSIM",
                    status: "not_connected"
                },
                {
                    component: "Government approval",
                    status: "pending_authorisation"
                },
                {
                    component: "Carrier API",
                    status: "pending_official_api_access"
                },
                {
                    component: "Cell Broadcast",
                    status: "not_connected"
                }
            ],
            message:
                "These are configured statuses, not historical audit records."
        });
    }
);

/* ==========================================
   PERSISTENT CELLULAR DATABASE RECORDS
   Operations role required
   ========================================== */

app.get(
    "/api/cellular/records",
    requireAuthentication,
    requireRole("operations"),
    async (req, res) => {
        try {
            const records =
                await getCellularIntegrationRecords();

            res.json({
                success: true,
                source: "supabase",
                persistent: true,
                records
            });

        } catch (error) {
            console.error(
                "Cellular database error:",
                error.message
            );

            res.status(503).json({
                success: false,
                message:
                    "Could not retrieve cellular integration records."
            });
        }
    }
);

/* ==========================================
   AUTHENTICATED USER INFORMATION
   ========================================== */

app.get(
    "/api/auth/me",
    requireAuthentication,
    async (req, res) => {
        try {
            const roles = await getUserRoles(
                req.user.id,
                req.accessToken
            );

            res.json({
                success: true,
                user: req.user,
                roles
            });

        } catch (error) {
            console.error(error.message);

            res.status(503).json({
                success: false,
                message: "Could not load user roles."
            });
        }
    }
);

/* ==========================================
   AUTHENTICATED ROLE INFORMATION
   ========================================== */

app.get(
    "/api/auth/roles",
    requireAuthentication,
    async (req, res) => {
        try {
            const roles = await getUserRoles(
                req.user.id,
                req.accessToken
            );

            res.json({
                success: true,
                roles
            });

        } catch (error) {
            console.error(error.message);

            res.status(503).json({
                success: false,
                message: "Could not retrieve roles."
            });
        }
    }
);

/* ==========================================
   PROTECTED INTERNAL WORKSPACE
   ========================================== */

app.get(
    "/api/secure/internal/status",
    requireAuthentication,
    requireRole("operations"),
    (req, res) => {
        res.json({
            success: true,
            workspace: "HawarSawar Operations",
            authorised: true,
            role: "operations"
        });
    }
);

/* ==========================================
   PROTECTED GOVERNMENT REVIEW WORKSPACE
   ========================================== */

app.get(
    "/api/secure/government/status",
    requireAuthentication,
    requireRole("government_review"),
    (req, res) => {
        res.json({
            success: true,
            workspace: "Government Review",
            authorised: true,
            role: "government_review",
            officialConnection: false
        });
    }
);

/* ==========================================
   PROTECTED CARRIER REVIEW WORKSPACE
   ========================================== */

app.get(
    "/api/secure/vodafone/status",
    requireAuthentication,
    requireRole("carrier_review"),
    (req, res) => {
        res.json({
            success: true,
            workspace: "Carrier Integration Review",
            authorised: true,
            role: "carrier_review",
            officialConnection: false
        });
    }
);

/* ==========================================
   ALERT DRAFT VALIDATION
   No public transmission.
   ========================================== */

function validateAlertDraft(req, res) {
    const {
        title,
        body,
        priority
    } = req.body || {};

    const allowedPriorities = [
        "low",
        "medium",
        "high",
        "critical"
    ];

    if (
        typeof title !== "string" ||
        typeof body !== "string" ||
        typeof priority !== "string"
    ) {
        return res.status(400).json({
            success: false,
            message: "Invalid alert information."
        });
    }

    const cleanTitle = title.trim();
    const cleanBody = body.trim();
    const cleanPriority = priority.toLowerCase();

    if (
        !cleanTitle ||
        cleanTitle.length > 120 ||
        !cleanBody ||
        cleanBody.length > 5000 ||
        !allowedPriorities.includes(cleanPriority)
    ) {
        return res.status(400).json({
            success: false,
            message: "Alert draft validation failed."
        });
    }

    return res.json({
        success: true,
        valid: true,
        transmission: false,
        status: "validated_draft",
        message: "Draft passed basic validation."
    });
}

/* ==========================================
   EXISTING DRAFT VALIDATION ROUTE
   ========================================== */

app.post(
    "/api/alerts/validate",
    validateAlertDraft
);

/* ==========================================
   PROTECTED DRAFT VALIDATION
   ========================================== */

app.post(
    "/api/secure/alerts/validate",
    requireAuthentication,
    requireRole("operations"),
    validateAlertDraft
);

/* ==========================================
   NOT FOUND
   ========================================== */

app.use((req, res) => {
    res.status(404).json({
        success: false,
        message: "API endpoint not found."
    });
});

/* ==========================================
   ERROR HANDLER
   ========================================== */

app.use((error, req, res, next) => {
    console.error(
        "HawarSawar error:",
        error.message
    );

    const status =
        error.message === "Origin not allowed by CORS."
            ? 403
            : 500;

    res.status(status).json({
        success: false,
        message: "Request could not be completed."
    });
});

/* ==========================================
   START SERVER
   ========================================== */

app.listen(PORT, "0.0.0.0", () => {
    console.log("--------------------------------");
    console.log("HAWARSAWAR API");
    console.log("--------------------------------");

    console.log("Version: 2.2.0");
    console.log("Port:", PORT);

    console.log(
        "Environment:",
        process.env.NODE_ENV || "development"
    );

    console.log(
        "Allowed frontend origins:",
        allowedOrigins
    );

    console.log(
        "Supabase URL:",
        SUPABASE_URL
    );

    console.log(
        "Supabase publishable key:",
        SUPABASE_PUBLISHABLE_KEY
            ? "Configured"
            : "Missing"
    );

    console.log(
        "Supabase secret key:",
        SUPABASE_SECRET_KEY
            ? "Configured"
            : "Missing"
    );

    console.log("Supabase authentication: configured");
    console.log("Role authorisation: configured");
    console.log("Cellular database endpoint: configured");
    console.log("IMEI collection: disabled");
    console.log("eSIM management: disabled");
    console.log("Cell Broadcast: not connected");
    console.log("Public emergency transmission: disabled");
    console.log("Server started successfully.");
});
