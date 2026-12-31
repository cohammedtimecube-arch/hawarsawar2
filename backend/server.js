
"use strict";

/* ==========================================
   HAWARSAWAR API SERVER
   Internal Coordination Platform
   ========================================== */

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();

const PORT = process.env.PORT || 3000;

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
        // Allow requests without an Origin header,
        // such as direct health checks.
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
   HOME ROUTE
   ========================================== */

app.get("/", (req, res) => {
    res.json({
        success: true,
        service: "HawarSawar API",
        message: "Backend is running.",
        version: "1.0.0"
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
   PARTY STATUS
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
   ALERT DRAFT VALIDATION
   No public transmission.
   ========================================== */

app.post("/api/alerts/validate", (req, res) => {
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
});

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
    console.log("Port:", PORT);
    console.log("Environment:", process.env.NODE_ENV || "development");
    console.log("Allowed frontend origins:", allowedOrigins);
    console.log("Server started successfully.");
});
