"use strict";

/* ==========================================
   HAWARSAWAR
   FRONTEND API CONNECTION
   ========================================== */

(() => {

    const API_BASE_URL = "https://hawarsawar2.onrender.com";

    const HawarAPI = {

        async request(endpoint, options = {}) {

            try {

                const response = await fetch(
                    `${API_BASE_URL}${endpoint}`,
                    {
                        method: options.method || "GET",

                        headers: {
                            "Content-Type": "application/json",
                            ...(options.headers || {})
                        },

                        body: options.body
                            ? JSON.stringify(options.body)
                            : undefined
                    }
                );

                const data = await response.json();

                return {
                    success: response.ok && data.success === true,
                    status: response.status,
                    ...data
                };

            } catch (error) {

                console.error("HawarSawar API error:", error);

                return {
                    success: false,
                    message: "Unable to connect to the HawarSawar backend."
                };
            }
        },

        async healthCheck() {
            return this.request("/api/health");
        },

        async getIntegrations() {
            return this.request("/api/integrations");
        },

        async getInternalStatus() {
            return this.request("/api/internal/status");
        },

        async getGovernmentStatus() {
            return this.request("/api/government/status");
        },

        async getVodafoneStatus() {
            return this.request("/api/vodafone/status");
        },

        async validateAlert(title, body, priority) {

            return this.request("/api/alerts/validate", {
                method: "POST",

                body: {
                    title,
                    body,
                    priority
                }
            });
        }

    };

    window.HawarAPI = Object.freeze(HawarAPI);

    console.log("HawarSawar API module loaded.");

})();
