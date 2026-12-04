/* SPDX-License-Identifier: GPL-3.0-or-later
 * One immutable delivery mode for the complete frontend ESI tree.
 * Only the top request may establish it, before child tasks are created.
 * Restarted requests and parallel children only read the same value. No URL,
 * visitor header, child response or shared mutable continuation selects it.
 */
static const char parallel_esi_top_token;
static unsigned parallel_esi_modes[2] = {0, 1};

VCL_VOID vmod_parallel_esi_select(VRT_CTX, VCL_BOOL enabled) {
    struct vmod_priv *priv;
    if (ctx->req->esi_level) return;
    priv = VRT_priv_top(ctx, &parallel_esi_top_token);
    if (!priv) {
        VRT_fail(ctx, "ESI delivery mode association unavailable");
        return;
    }
    if (!priv->priv) priv->priv = &parallel_esi_modes[enabled ? 1 : 0];
}

VCL_BOOL vmod_parallel_esi(VRT_CTX) {
#ifdef UC_NATIVE_PUBLIC_PROBE
    /* A read-only canonical acquisition is not an output ESI child and has
     * no pESI transport state. Never re-add its filter after source capture. */
    if (inventory_probe_frame(ctx) || inventory_fetch_active(ctx)) return 0;
#endif
    if (delivery_copy_active(ctx) || copy_encode_active(ctx)) return 0;
    struct vmod_priv *priv = VRT_priv_top_get(ctx, &parallel_esi_top_token);
    return priv && priv->priv == &parallel_esi_modes[1];
}
