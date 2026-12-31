
"use strict";

/* ==========================================
   HAWARSAWAR3
   SUPABASE CONFIGURATION
   ========================================== */

window.HawarSupabaseConfig = Object.freeze({

    projectUrl:
        "https://hpoiqkjwljlfmcdxctge.supabase.co",

    publishableKey:
        "sb_publishable_mc6bvUQ11fRcuCbmwRvmgg_mHjBA9g-",

    isConfigured() {
        return (
            this.projectUrl.startsWith("https://") &&
            this.publishableKey.startsWith("sb_publishable_")
        );
    }

});

console.log("HawarSawar3 Supabase configuration loaded.");
