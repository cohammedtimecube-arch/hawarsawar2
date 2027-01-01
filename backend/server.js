
"use strict";

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();

const PORT = process.env.PORT || 3000;

const SUPABASE_URL = (
    process.env.SUPABASE_URL ||
    "https://hpoiqkjwljlfmcdxctge.supabase.co"
).replace(/\/+$/, "");

const SUPABASE_PUBLISHABLE_KEY =
    process.env.SUPABASE_PUBLISHABLE_KEY || "";

const SUPABASE_SECRET_KEY =
    process.env.SUPABASE_SECRET_KEY || "";

const allowedOrigins = [
    "https://hawarsawar2-1.onrender.com",
    ...(process.env.ALLOWED_ORIGIN || "")
        .split(",")
        .map(origin => origin.trim())
        .filter(Boolean)
];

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
        status: "pending_official_access",
        authorised: false
    },

    carrier: {
        provider: "Vodafone Qatar",
        status: "pending_official_access",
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
            "Public emergency broadcasting requires authorised government and telecommunications infrastructure."
    }
};

app.disable("x-powered-by");

app.use(helmet());

app.use(cors({
    origin: function (origin, callback) {
        if (!origin || allowedOrigins.includes(origin)) {
            return callback(null, true);
        }

        return callback(
            new Error("Origin is not authorised.")
        );
    },
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: [
        "Content-Type",
        "Authorization",
        "apikey"
    ]
}));

app.use(express.json({
    limit: "20kb"
}));

const apiLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 100,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: {
        success: false,
        message: "Too many requests. Please try again later."
    }
});

app.use("/api", apiLimiter);


// --------------------------------------------------
// SUPABASE AUTHENTICATION
// --------------------------------------------------

async function verifySupabaseToken(token) {
    if (!SUPABASE_PUBLISHABLE_KEY) {
        throw new Error(
            "Supabase publishable key is not configured."
        );
    }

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

    if (!user || !user.id) {
        return null;
    }

    return user;
}

async function requireAuthentication(req, res, next) {
    try {
        const authorization =
            req.headers.authorization || "";

        if (!authorization.startsWith("Bearer ")) {
            return res.status(401).json({
                success: false,
                message: "Authentication required."
            });
        }

        const token = authorization.slice(7).trim();

        if (!token) {
            return res.status(401).json({
                success: false,
                message: "Missing access token."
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
            email: user.email || null
        };

        req.accessToken = token;

        next();

    } catch (error) {
        console.error(
            "Authentication error:",
            error.message
        );

        res.status(503).json({
            success: false,
            message: "Authentication service unavailable."
        });
    }
}


// --------------------------------------------------
// USER ROLE MANAGEMENT
// --------------------------------------------------

async function getUserRoles(userId, accessToken) {
    if (!SUPABASE_PUBLISHABLE_KEY) {
        throw new Error(
            "Supabase publishable key is not configured."
        );
    }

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
            `Role lookup failed: HTTP ${response.status}.`
        );
    }

    const records = await response.json();

    if (!Array.isArray(records)) {
        throw new Error("Invalid role response.");
    }

    const allowedRoles = [
        "operations",
        "government_review",
        "carrier_review"
    ];

    return records
        .map(record => record.role)
        .filter(role => allowedRoles.includes(role));
}

function requireRole(requiredRole) {
    return async function (req, res, next) {
        try {
            const roles = await getUserRoles(
                req.user.id,
                req.accessToken
            );

            req.roles = roles;

            if (!roles.includes(requiredRole)) {
                return res.status(403).json({
                    success: false,
                    message: "You do not have permission to access this resource."
                });
            }

            next();

        } catch (error) {
            console.error(
                "Role verification error:",
                error.message
            );

            res.status(503).json({
                success: false,
                message: "Could not verify account permissions."
            });
        }
    };
}


// --------------------------------------------------
// CELLULAR DATABASE FUNCTIONS
// --------------------------------------------------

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
        order: "created_at.asc"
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
            "Cellular database error:",
            response.status,
            errorText.slice(0, 500)
        );

        throw new Error(
            `Cellular database request failed: HTTP ${response.status}.`
        );
    }

    const records = await response.json();

    if (!Array.isArray(records)) {
        throw new Error("Invalid cellular database response.");
    }

    return records;
}


// --------------------------------------------------
// PERSISTENT CELLULAR AUDIT HISTORY
// --------------------------------------------------

async function getCellularAuditRecords() {
    if (!SUPABASE_SECRET_KEY) {
        throw new Error(
            "Supabase secret key is not configured."
        );
    }

    const query = new URLSearchParams({
        select: [
            "id",
            "integration_name",
            "operation",
            "previous_record",
            "new_record",
            "changed_at",
            "changed_by"
        ].join(","),
        order: "changed_at.desc",
        limit: "100"
    });

    const response = await fetch(
        `${SUPABASE_URL}/rest/v1/hawarsawar_cellular_audit?${query}`,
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
            "Cellular audit database error:",
            response.status,
            errorText.slice(0, 500)
        );

        throw new Error(
            `Cellular audit request failed: HTTP ${response.status}.`
        );
    }

    const records = await response.json();

    if (!Array.isArray(records)) {
        throw new Error(
            "Invalid cellular audit response."
        );
    }

    return records;
}


// --------------------------------------------------
// BASIC INFORMATION ROUTES
// --------------------------------------------------

app.get("/", (req, res) => {
    res.json({
        success: true,
        name: "HawarSawar",
        version: "2.2.0",
        status: "LIVE",
        message: "HawarSawar backend is running."
    });
});

app.get("/api/health", (req, res) => {
    res.json({
        success: true,
        status: "healthy",
        service: "HawarSawar API",
        version: "2.2.0",
        timestamp: new Date().toISOString()
    });
});

app.get("/api/integrations", (req, res) => {
    res.json({
        success: true,
        integrations: [
            {
                name: "HawarSawar Internal API",
                status: "AVAILABLE"
            },
            {
                name: "Government Integration",
                status: "PENDING_OFFICIAL_ACCESS"
            },
            {
                name: "Vodafone Qatar",
                status: "PENDING_OFFICIAL_ACCESS"
            },
            {
                name: "Cell Broadcast",
                status: "NOT_CONNECTED",
                transmissionEnabled: false
            }
        ]
    });
});

app.get("/api/internal/status", (req, res) => {
    res.json({
        success: true,
        service: "HawarSawar Internal API",
        status: "AVAILABLE"
    });
});

app.get("/api/government/status", (req, res) => {
    res.json({
        success: true,
        service: "Government Integration",
        status: "PENDING_OFFICIAL_ACCESS",
        authorised: false,
        transmissionEnabled: false
    });
});

app.get("/api/vodafone/status", (req, res) => {
    res.json({
        success: true,
        service: "Vodafone Qatar",
        status: "PENDING_OFFICIAL_ACCESS",
        authorised: false,
        transmissionEnabled: false
    });
});


// --------------------------------------------------
// CELLULAR INFORMATION ROUTES
// --------------------------------------------------

app.get("/api/cellular/status", (req, res) => {
    res.json({
        success: true,
        cellular: cellularIntegration
    });
});

app.get(
    "/api/cellular/device",
    requireAuthentication,
    (req, res) => {
        res.json({
            success: true,
            user: {
                id: req.user.id
            },
            deviceIdentification:
                cellularIntegration.deviceIdentification,
            esim: cellularIntegration.esim,
            explanation:
                "This endpoint does not collect IMEI information or manage eSIM subscriptions."
        });
    }
);

app.get(
    "/api/cellular/government",
    requireAuthentication,
    requireRole("government_review"),
    (req, res) => {
        res.json({
            success: true,
            government: cellularIntegration.government,
            publicTransmissionEnabled: false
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
            carrier: cellularIntegration.carrier,
            publicTransmissionEnabled: false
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
            cellBroadcast: cellularIntegration.cellBroadcast,
            publicTransmission:
                cellularIntegration.publicTransmission
        });
    }
);


// --------------------------------------------------
// CELLULAR DATABASE RECORDS
// --------------------------------------------------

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
                recordCount: records.length,
                records
            });

        } catch (error) {
            console.error(
                "Cellular records error:",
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


// --------------------------------------------------
// PERSISTENT CELLULAR AUDIT ENDPOINT
// --------------------------------------------------

app.get(
    "/api/cellular/audit",
    requireAuthentication,
    requireRole("operations"),
    async (req, res) => {
        try {
            const records =
                await getCellularAuditRecords();

            res.json({
                success: true,
                source: "supabase",
                persistent: true,
                recordCount: records.length,
                records
            });

        } catch (error) {
            console.error(
                "Persistent cellular audit error:",
                error.message
            );

            res.status(503).json({
                success: false,
                message:
                    "Could not retrieve persistent cellular audit history."
            });
        }
    }
);


// --------------------------------------------------
// AUTHENTICATION AND ROLE ROUTES
// --------------------------------------------------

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
            console.error(
                "User information error:",
                error.message
            );

            res.status(503).json({
                success: false,
                message: "Could not retrieve user permissions."
            });
        }
    }
);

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
            console.error(
                "Role retrieval error:",
                error.message
            );

            res.status(503).json({
                success: false,
                message: "Could not retrieve account roles."
            });
        }
    }
);


// --------------------------------------------------
// PROTECTED WORKSPACES
// --------------------------------------------------

app.get(
    "/api/secure/internal/status",
    requireAuthentication,
    requireRole("operations"),
    (req, res) => {
        res.json({
            success: true,
            workspace: "operations",
            service: "HawarSawar Internal API",
            status: "AVAILABLE"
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
            workspace: "government_review",
            service: "Government Integration",
            status: "PENDING_OFFICIAL_ACCESS",
            authorised: false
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
            workspace: "carrier_review",
            service: "Vodafone Qatar",
            status: "PENDING_OFFICIAL_ACCESS",
            authorised: false
        });
    }
);


// --------------------------------------------------
// ALERT DRAFT VALIDATION
// --------------------------------------------------

function validateAlertDraft(data) {
    if (!data || typeof data !== "object") {
        return {
            valid: false,
            message: "Invalid alert data."
        };
    }

    const title =
        typeof data.title === "string"
            ? data.title.trim()
            : "";

    const body =
        typeof data.body === "string"
            ? data.body.trim()
            : "";

    const priority =
        typeof data.priority === "string"
            ? data.priority.toUpperCase()
            : "NORMAL";

    const allowedPriorities = [
        "LOW",
        "NORMAL",
        "HIGH",
        "CRITICAL"
    ];

    if (!title || title.length > 150) {
        return {
            valid: false,
            message:
                "Alert title is required and must not exceed 150 characters."
        };
    }

    if (!body || body.length > 3000) {
        return {
            valid: false,
            message:
                "Alert body is required and must not exceed 3000 characters."
        };
    }

    if (!allowedPriorities.includes(priority)) {
        return {
            valid: false,
            message: "Invalid alert priority."
        };
    }

    return {
        valid: true,
        alert: {
            title,
            body,
            priority
        }
    };
}

app.post("/api/alerts/validate", (req, res) => {
    const result = validateAlertDraft(req.body);

    if (!result.valid) {
        return res.status(400).json({
            success: false,
            message: result.message
        });
    }

    res.json({
        success: true,
        message: "Alert draft validated. No alert was transmitted.",
        alert: result.alert,
        status: "DRAFT",
        transmission: false
    });
});

app.post(
    "/api/secure/alerts/validate",
    requireAuthentication,
    requireRole("operations"),
    (req, res) => {
        const result = validateAlertDraft(req.body);

        if (!result.valid) {
            return res.status(400).json({
                success: false,
                message: result.message
            });
        }

        res.json({
            success: true,
            message:
                "Authorised operations draft validated. No public alert was transmitted.",
            alert: result.alert,
            status: "DRAFT",
            transmission: false,
            publicBroadcast: false
        });
    }
);


// --------------------------------------------------
// 404 AND ERROR HANDLING
// --------------------------------------------------

app.use((req, res) => {
    res.status(404).json({
        success: false,
        message: "API endpoint not found."
    });
});

app.use((error, req, res, next) => {
    console.error(
        "Server error:",
        error.message
    );

    if (res.headersSent) {
        return next(error);
    }

    res.status(500).json({
        success: false,
        message: "An internal server error occurred."
    });
});


// --------------------------------------------------
// START SERVER
// --------------------------------------------------

app.listen(PORT, "0.0.0.0", () => {
    console.log(
        `HawarSawar API v2.2.0 running on port ${PORT}`
    );

    console.log(
        "Supabase URL configured:",
        Boolean(SUPABASE_URL)
    );

    console.log(
        "Supabase publishable key configured:",
        Boolean(SUPABASE_PUBLISHABLE_KEY)
    );

    console.log(
        "Supabase secret key configured:",
        Boolean(SUPABASE_SECRET_KEY)
    );

    console.log(
        "Public emergency transmission: DISABLED"
    );
});
