
"use strict";

/* ==========================================
   HAWARSAWAR API SERVER
   Internal Coordination Platform
   Version 2.0 - Authentication & Roles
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

// The publishable key is not a service-role key.
// It is safe for browser/client use, but RLS is
// still required to protect database records.

const SUPABASE_URL =
    process.env.SUPABASE_URL ||
    "https://hpoiqkjwljlfmcdxctge.supabase.co";

const SUPABASE_PUBLISHABLE_KEY =
    process.env.SUPABASE_PUBLISHABLE_KEY ||
    "sb_publishable_mc6bvUQ11fRcuCbmwRvmgg_mHjBA9g-";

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
            message: "Authentication service temporarily unavailable."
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
                    message: "You do not have permission for this operation.",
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
   HOME ROUTE
   ========================================== */

app.get("/", (req, res) => {
    res.json({
        success: true,
        service: "HawarSawar API",
        message: "Backend is running.",
        version: "2.0.0"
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
            vodafone: "pending_official_api_access"
        }
    });
});

/* ==========================================
   PUBLIC PARTY STATUS
   These return general status information only.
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
   Operations role required.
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
    console.log("Version: 2.0.0");
    console.log("Port:", PORT);
    console.log(
        "Environment:",
        process.env.NODE_ENV || "development"
    );
    console.log(
        "Allowed frontend origins:",
        allowedOrigins
    );
    console.log("Supabase authentication: configured");
    console.log("Role authorisation: configured");
    console.log("Public emergency transmission: disabled");
    console.log("Server started successfully.");
});
