# Optional parallel ESI setup

Install or update the addon through Webuzo first. The ordinary service and serial
ESI must already work. This optional setup does not replace Varnish, change website
routes, enable websites or change saved per-site switches.

Run as root:

```sh
clear
clear
python3 -I /usr/local/webuzo/plugins/varnish-for-webuzo/src/parallel_esi_install.py
```

The command uses the installed engine/SDK, installs missing build dependencies
without replacing that engine, verifies the two pinned source archives and builds
the optional module in addon-owned storage. It never builds or patches the Varnish
core. It runs the shipped public-sibling and separate-private-owner scenarios
against the actual Webuzo policy with ordinary native privilege separation.
Only successful observations create a compatibility witness. A matching existing
build and witness are reused rather than running the scenarios again.

For a site with custom profile/site VCL or aggressive mode, qualify its actual
pipeline using its site ID from the panel's site data:

```sh
clear
clear
python3 -I /usr/local/webuzo/plugins/varnish-for-webuzo/src/parallel_esi_install.py --site SITE_ID
```

After success, enable **Parallel ESI** for the desired **UltraCache** site and
click **Save & Apply**. Confirm that it is active, then refresh the compatible
UltraCache application's capabilities. Previously enabled sites still require
Save & Apply to load a newly qualified pipeline. The preparation command itself
does not start or reload the service.

Webuzo ZIP activation is noninteractive, so it does not ask a terminal Yes/No
question like Hestia's shell installer. Optional preparation is an explicit root
maintenance command included in the ZIP. Saved site choices remain intact.

A changed engine, SDK, native module or relevant pipeline requires matching
qualification. Missing or incompatible optional code retains serial ESI. Failed
builds and failed scenarios do not publish a passing witness. Pending apply or
resize transactions must complete through their normal recovery owner first.

These two scenarios use synthetic HTTP origins. They establish native assembly
compatibility, not WordPress/theme correctness or a whole-site speed guarantee.
