# Additive original-route selection; old prepare/recovery remains unchanged.
sub scp_selection_context {
    @@PUBLIC_SELECTION_RULES@@
}
sub scp_public_source_diagnostic {
    unset resp.http.X-UltraCache-Delivery-Inline-Selection-Version;
    unset resp.http.X-UltraCache-Delivery-Personal-Version;
    unset resp.http.X-UltraCache-Delivery-Public-Source-Version;
    unset resp.http.X-UltraCache-Delivery-Public-Source-Role;
    unset resp.http.X-UltraCache-Delivery-Public-Source-Outcome;
    unset resp.http.X-UltraCache-Delivery-Public-Source-Projection-Version;
    unset resp.http.X-UltraCache-Delivery-Public-Source-Projection;
    unset resp.http.X-UltraCache-Delivery-Public-Source-Fallback;
    unset resp.http.X-UltraCache-Public-Source-Outcome;
    if (cookie_handoff.delivery_public_source_outcome()) {
        set resp.http.X-UltraCache-Public-Source-Outcome = cookie_handoff.delivery_public_source_outcome();
    }
}

# Called only inside the adapters' existing authenticated capabilities branch.
sub scp_selection_negotiate {
    std.collect(req.http.X-UltraCache-Public-Selection-Source-Retention-Version);
    if (req.http.X-UltraCache-Public-Selection-Source-Retention-Version &&
        (req.http.X-UltraCache-Public-Selection-Source-Retention-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Enabled != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Projection-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Inline-Version != "1")) {
        return (synth(400,"Invalid source retention declaration"));
    }
    std.collect(req.http.X-UltraCache-Public-Selection-Guest-Version);
    std.collect(req.http.X-UltraCache-Public-Selection-Guest-Policy);
    std.collect(req.http.X-UltraCache-Public-Selection-Version);
    std.collect(req.http.X-UltraCache-Public-Selection-Enabled);
    std.collect(req.http.X-UltraCache-Public-Selection-WordPress-Policy);
    std.collect(req.http.X-UltraCache-Public-Selection-Cookies);
    std.collect(req.http.X-UltraCache-Public-Selection-Scope);
    std.collect(req.http.X-UltraCache-Public-Selection-Backend-Features-Version);
    if (req.http.X-UltraCache-Public-Selection-Backend-Features-Version &&
        (req.http.X-UltraCache-Public-Selection-Backend-Features-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Enabled !~ "^[01]$")) {
        return (synth(400,"Invalid backend features declaration"));
    }
    std.collect(req.http.X-UltraCache-Public-Selection-Public-Source-Version);
    std.collect(req.http.X-UltraCache-Public-Selection-Public-Source-Projection-Version);
    std.collect(req.http.X-UltraCache-Public-Selection-Personal-Version);
    if (req.http.X-UltraCache-Public-Selection-Personal-Version &&
        (req.http.X-UltraCache-Public-Selection-Personal-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Projection-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Guest-Version != "1")) {
        return (synth(400,"Invalid personal selection declaration"));
    }
    std.collect(req.http.X-UltraCache-Public-Selection-Inline-Version);
    if (req.http.X-UltraCache-Public-Selection-Inline-Version &&
        (req.http.X-UltraCache-Public-Selection-Inline-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Projection-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Guest-Version != "1")) {
        return (synth(400,"Invalid inline selection declaration"));
    }
    std.collect(req.http.X-UltraCache-Public-Selection-Guest-Public-ESI-Version);
    std.collect(req.http.X-UltraCache-Public-Selection-Inline-Cookie-Version);
    if (req.http.X-UltraCache-Public-Selection-Inline-Cookie-Version &&
        (req.http.X-UltraCache-Public-Selection-Inline-Cookie-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Inline-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Projection-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Guest-Version != "1")) {
        return (synth(400,"Invalid cookie inline selection declaration"));
    }
    if (req.http.X-UltraCache-Public-Selection-Guest-Public-ESI-Version &&
        (req.http.X-UltraCache-Public-Selection-Guest-Public-ESI-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Guest-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Projection-Version != "1")) {
        return (synth(400,"Invalid guest public ESI declaration"));
    }
    call scp_fragment_validate;
    if (req.http.X-UltraCache-Public-Selection-Public-Source-Projection-Version &&
        (req.http.X-UltraCache-Public-Selection-Public-Source-Projection-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Public-Source-Version != "1")) {
        return (synth(400,"Invalid public source projection declaration"));
    }
    if (req.http.X-UltraCache-Public-Selection-Public-Source-Version &&
        (req.http.X-UltraCache-Public-Selection-Public-Source-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Version != "1" ||
         req.http.X-UltraCache-Public-Selection-Enabled !~ "^[01]$")) {
        return (synth(400,"Invalid public source declaration"));
    }
    if (req.http.X-UltraCache-Public-Selection-Version ||
        req.http.X-UltraCache-Public-Selection-Enabled ||
        req.http.X-UltraCache-Public-Selection-WordPress-Policy ||
        req.http.X-UltraCache-Public-Selection-Cookies ||
        req.http.X-UltraCache-Public-Selection-Guest-Version ||
        req.http.X-UltraCache-Public-Selection-Guest-Policy) {
        if ((req.http.X-SCP-Profile != "ultracache" && req.http.X-UltraCache-Public-Selection-Enabled != "0") ||
            req.http.X-UltraCache-Public-Selection-Version != "1" ||
            req.http.X-UltraCache-Public-Selection-Enabled !~ "^[01]$") {
            return (synth(400, "Invalid public selection declaration"));
        }
        if ((req.http.X-UltraCache-Public-Selection-Guest-Version || req.http.X-UltraCache-Public-Selection-Guest-Policy) &&
            (req.http.X-UltraCache-Public-Selection-Guest-Version != "1" ||
             req.http.X-UltraCache-Public-Selection-Guest-Policy !~ "^[0-9a-f]{64}$")) {
            return (synth(400, "Invalid guest publication declaration"));
        }
        if (!cookie_handoff.selection_register(req.http.X-SCP-Site,req.http.host,
            req.http.X-UltraCache-Public-Selection-Scope,
            req.http.X-UltraCache-Public-Selection-WordPress-Policy,
            req.http.X-UltraCache-Public-Selection-Cookies,
            req.http.X-UltraCache-Public-Selection-Enabled == "1",
            req.http.X-UltraCache-Public-Selection-Guest-Policy)) {
            return (synth(400, "Public selection declaration rejected"));
        }
    }
    # Scope alone is a read-only query. Only plain probes may default to root;
    # a declaration above always requires its explicit application scope.
    if (req.http.X-UltraCache-Public-Selection-Scope) {
        set req.http.X-SCP-Selection-Scope = req.http.X-UltraCache-Public-Selection-Scope;
    } else {
        # Assigning an absent field first would create a present-empty header.
        set req.http.X-SCP-Selection-Scope = "/";
    }
    set req.http.X-SCP-Selection-Names = cookie_handoff.selection_names(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope);
    set req.http.X-SCP-Selection-Operation = "actions";
    call scp_selection_context;
    unset req.http.X-SCP-Selection-Operation;
}

sub scp_selection_capabilities {
    unset resp.http.X-UltraCache-VCL-Completed-Publication-Version;
    unset resp.http.X-UltraCache-VCL-Public-Selection-JavaScript-Registration-Version;
    unset resp.http.X-UltraCache-VCL-Public-Selection-Source-Retention-Version;
    unset resp.http.X-UltraCache-VCL-Public-Selection-Enabled;
    unset resp.http.X-UltraCache-VCL-Public-Selection-Inline-Cookie-Version;
    if (req.http.X-SCP-Profile == "ultracache" && resp.status == 200 &&
        req.http.X-UltraCache-Operation == "capabilities") {
        if (cookie_handoff.completed_publication_available(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope)) {
            set resp.http.X-UltraCache-VCL-Completed-Publication-Version = "1";
        }
        if (cookie_handoff.selection_javascript_registration_available()) {
            set resp.http.X-UltraCache-VCL-Public-Selection-JavaScript-Registration-Version = "1";
        }
        if (req.http.X-SCP-Warm-Projection-Supported == "1") {
            set resp.http.X-UltraCache-VCL-Warm-Projection-Version = "1";
            set resp.http.X-UltraCache-VCL-Warm-Delivery-Version = "1";
        }
        set resp.http.X-UltraCache-VCL-Capabilities = resp.http.X-UltraCache-VCL-Capabilities + ",public-selection";
        set resp.http.X-UltraCache-VCL-Public-Selection-Version = "1";
        if (cookie_handoff.selection_backend_features(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope)) {
            set resp.http.X-UltraCache-VCL-Public-Selection-Backend-Features-Version = "1";
        }
        if (cookie_handoff.selection_public_source(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope)) {
            set resp.http.X-UltraCache-VCL-Public-Selection-Public-Source-Version = "1";
        }
        if (cookie_handoff.selection_public_projection(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope)) {
            set resp.http.X-UltraCache-VCL-Public-Selection-Public-Source-Projection-Version = "1";
        }
        if (cookie_handoff.selection_personal(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope)) {
            set resp.http.X-UltraCache-VCL-Personal-Selection-Version = "1";
        }
        if (cookie_handoff.selection_inline(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope)) {
            set resp.http.X-UltraCache-VCL-Public-Selection-Inline-Version = "1";
        }
        if (cookie_handoff.selection_inline_cookie(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope)) {
            set resp.http.X-UltraCache-VCL-Public-Selection-Inline-Cookie-Version = "1";
        }
        if (cookie_handoff.selection_source_retention(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope)) {
            set resp.http.X-UltraCache-VCL-Public-Selection-Source-Retention-Version = "1";
        }
        if (cookie_handoff.selection_guest_public_esi(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope)) {
            set resp.http.X-UltraCache-VCL-Guest-Public-ESI-Version = "1";
        }
        set resp.http.X-UltraCache-VCL-Public-Selection-Canonical-Host = req.http.host;
        set resp.http.X-UltraCache-VCL-Publication-Reselect-Version = "1";
        set resp.http.X-UltraCache-VCL-Guest-Publication-Version = "1";
        set resp.http.X-UltraCache-VCL-Guest-Inputs-Version = "1";
        unset resp.http.X-UltraCache-VCL-Guest-Publication-Policy;
        set resp.http.X-UltraCache-VCL-Guest-Publication-Policy = cookie_handoff.selection_guest_policy(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope);
        if (resp.http.X-UltraCache-VCL-Guest-Publication-Policy !~ "^[0-9a-f]{64}$") {
            unset resp.http.X-UltraCache-VCL-Guest-Publication-Policy;
        }
        set resp.http.X-UltraCache-VCL-Delivery-Outcome-Version = "1";
        set resp.http.X-UltraCache-VCL-Cookie-Delivery-Version = "1";
        set resp.http.X-UltraCache-VCL-Public-Selection-Epoch = cookie_handoff.selection_epoch();
        set resp.http.X-UltraCache-VCL-Public-Selection-Native-Policy = req.http.X-SCP-Selection-Native-Policy;
        set resp.http.X-UltraCache-VCL-Public-Selection-WordPress-Policy = cookie_handoff.selection_wordpress_policy(req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope);
        unset resp.http.X-UltraCache-VCL-Public-Selection-Scope;
        if (resp.http.X-UltraCache-VCL-Public-Selection-WordPress-Policy !~ "^[0-9a-f]{64}$") {
            unset resp.http.X-UltraCache-VCL-Public-Selection-WordPress-Policy;
        } else {
            set resp.http.X-UltraCache-VCL-Public-Selection-Scope = req.http.X-SCP-Selection-Scope;
            set resp.http.X-UltraCache-VCL-Public-Selection-Enabled = cookie_handoff.selection_enabled(
                req.http.X-SCP-Site,req.http.host,req.http.X-SCP-Selection-Scope);
            if (resp.http.X-UltraCache-VCL-Public-Selection-Enabled !~ "^[01]$") {
                unset resp.http.X-UltraCache-VCL-Public-Selection-Enabled;
            }
        }
        set resp.http.X-UltraCache-VCL-Public-Selection-Actions = req.http.X-SCP-Selection-Actions;
    }
}

# Only called after the adapter's loopback/site-token control authentication.
sub scp_completed_publication_control {
    if (req.http.X-UltraCache-Operation ~ "^completed-publication-(reserve|commit|cancel)$") {
        set req.http.X-SCP-Selection-Operation = "completed-publication";
        set req.http.X-SCP-Completed-Publication-Status = "503";
        call scp_selection_context;
        unset req.http.X-SCP-Selection-Operation;
        if (req.http.X-SCP-Completed-Publication-Status == "-1") { return (restart); }
        return (synth(std.integer(req.http.X-SCP-Completed-Publication-Status,503),"Completed publication"));
    }
}

# All ordinary auth/route/cookie decisions have already run. A browser's
# Cache-Control/Pragma revalidation headers do not disable this lookup.
sub scp_selection_recv {
    if (cookie_handoff.delivery_reselect_pending()) {
        set req.http.X-SCP-Selection-Operation = "reselect";
        call scp_selection_context;
        unset req.http.X-SCP-Selection-Operation;
        if (req.http.X-SCP-Selection-State == "1") { return (pass); }
        return (synth(503, "Publication reselection unavailable"));
    }
    # A canonical fragment operation is not a document publication, including
    # a top-level browser Ajax GET with Accept: text/html. Ordinary ingress,
    # route and cookie checks have already run; the application still verifies
    # the signed descriptor and public/private scope. This grants no cache or
    # private transport permission and never changes the original URL.
    if (req.http.X-SCP-Query ~ "(^|&)ultracache_esi=[^&]+(&|$)") {
        return;
    }
    # The producer validates this one-use diagnostic token before responding.
    # Its wire shape only routes the original request to that handler; it does
    # not authenticate the token or grant permission to retain its response.
    if (req.http.X-SCP-Query ~ "(^|&)ultracache_probe_compression=[0-9]{10}[.][a-f0-9]{32}[.][a-f0-9]{64}(&|$)") {
        set req.http.X-SCP-Reason = "ultracache-compression-probe";
        return (pass);
    }
    # These dedicated UltraCache diagnostics publish their own public canary,
    # before the application's normal template/publication lifecycle. Keep the
    # actual native cache and invalidation path: only omit application selection.
    # Existing ESI diagnostic handlers also exit before normal publication;
    # their WordPress token checks and native child transport remain in charge.
    # No request header can force this routing, and normal cookie/origin privacy
    # decisions still apply. Bound every route to its opaque 32-hex identifier.
    if (req.url ~ "(?i)^[^?]*/ultracache-varnishtest/[0-9a-f]{32}/?([?]|$)" ||
        req.http.X-SCP-Query ~ "(^|&)ultracache_varnish_canary=(?i:[0-9a-f]{32})(&|$)" ||
        req.url ~ "(?i)^[^?]*/ultracache/varnishtest/canary-[0-9a-f]{32}[.]html([?]|$)" ||
        req.url ~ "(?i)^[^?]*/ultracache/varnishtest/static-canary-[0-9a-f]{32}[.]css([?]|$)" ||
        req.http.X-SCP-Query ~ "(^|&)ultracache_esi_probe(_fragment|_private|_private_fragment)?=[^&]+(&|$)") {
        return;
    }
    if ((req.restarts == 0 || cookie_handoff.guest_fallback_ready()) &&
        (req.http.Accept ~ "(?i)(^|,)[[:blank:]]*(text/html|application/xhtml[+]xml)([[:blank:];,]|$)" ||
         ((!req.http.Accept || req.http.Accept ~ "(^|,)[[:blank:]]*[*]/[*]([[:blank:];,]|$)") &&
          (!req.http.Sec-Fetch-Dest || req.http.Sec-Fetch-Dest ~ "^(document|iframe|frame)$")))) {
        set req.http.X-SCP-Selection-Operation = "begin";
        set req.http.X-SCP-Selection-Eligible = "1";
        call scp_selection_context;
        unset req.http.X-SCP-Selection-Operation;
        if (req.http.X-SCP-Selection-State == "1") { return (pass); }
        if (req.http.X-SCP-Selection-State == "-1") { return (synth(503, "Public selection unavailable")); }
    }
    if (cookie_handoff.selection_manifest()) {
        cookie_handoff.selection_variant_apply();
        # Native Vary/hash distinguishes absent from present-but-empty.
        # A Shared-only cold selection must rejoin the original no-Variant key.
        if (req.http.X-SCP-Admin-Variant == "") { unset req.http.X-SCP-Admin-Variant; }
    }
    unset req.http.X-SCP-Selection-State;
}

sub scp_selection_origin {
    if (bereq.http.X-SCP-Warm-Projection-Supported == "1") {
        set bereq.http.X-UltraCache-VCL-Warm-Projection-Version = "1";
        set bereq.http.X-UltraCache-VCL-Warm-Delivery-Version = "1";
    }
    unset bereq.http.X-SCP-Warm-Projection-Supported;
    # Hints cannot authorize an operation. Registration needs a successful
    # authenticated capabilities request, not these request fields.
    set bereq.http.X-UltraCache-VCL-Public-Selection-Version = "1";
    set bereq.http.X-UltraCache-VCL-Guest-Publication-Version = "1";
    set bereq.http.X-UltraCache-VCL-Guest-Inputs-Version = "1";
    set bereq.http.X-UltraCache-VCL-Delivery-Outcome-Version = "1";
    set bereq.http.X-UltraCache-VCL-Cookie-Delivery-Version = "1";
    set bereq.http.X-UltraCache-VCL-Public-Selection-Epoch = cookie_handoff.selection_epoch();
    set bereq.http.X-UltraCache-VCL-Public-Selection-Native-Policy = bereq.http.X-SCP-Selection-Native-Policy;
}


# A shape-only private POST declaration. The producer still validates its
# separate public ticket/HMAC, origin, scope, policy and permitted issuer work.
sub scp_guest_issuer_recv {
    if (req.esi_level == 0 && req.method == "POST" &&
        req.http.X-SCP-Query ~ "(^|&)ultracache_guest_cookie_delivery=[^&]+(&|$)") {
        set req.http.X-SCP-Guest-Issuer-Query = regsub(req.http.X-SCP-Query,
            "(^|&)ultracache_guest_cookie_delivery=[^&]*(?=&|$)", "\1");
        if (req.http.X-SCP-Guest-Issuer-Query ~ "(^|&)ultracache_guest_cookie_delivery=") {
            unset req.http.X-SCP-Guest-Issuer-Query;
            return;
        }
        # Remove only that one operation pair and one adjacent separator.
        # Unrelated empty/repeated/encoded functional parameters are retained.
        if (req.http.X-SCP-Query ~ "^ultracache_guest_cookie_delivery=[^&]*&") {
            set req.http.X-SCP-Guest-Issuer-Query = regsub(req.http.X-SCP-Query,
                "^ultracache_guest_cookie_delivery=[^&]*&", "");
        } else if (req.http.X-SCP-Query ~ "^ultracache_guest_cookie_delivery=[^&]*$") {
            set req.http.X-SCP-Guest-Issuer-Query = "";
        } else {
            set req.http.X-SCP-Guest-Issuer-Query = regsub(req.http.X-SCP-Query,
                "&ultracache_guest_cookie_delivery=[^&]*(?=&|$)", "");
        }
        set req.http.X-SCP-Key-URL = regsub(req.url, "[?].*$", "");
        if (req.http.X-SCP-Guest-Issuer-Query != "") {
            set req.http.X-SCP-Key-URL = req.http.X-SCP-Key-URL + "?" + req.http.X-SCP-Guest-Issuer-Query;
        }
        call scp_normalize_key_copy;
        # The engine also hashes PASS requests. Keep this owned copy separate
        # from the ordinary raw-request hash fields that may be recomputed.
        set req.http.X-SCP-Guest-Issuer-Canonical = req.http.X-SCP-Key-URL;
        set req.http.X-SCP-Guest-Issuer = "1";
        unset req.http.X-SCP-Guest-Issuer-Query;
    }
}
