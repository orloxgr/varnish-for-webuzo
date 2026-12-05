"""Exercise the production analysis teardown without a Varnish service.

Native upgrade/reselection qualification is separate from this ownership test.
"""
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CC = shlex.split(os.environ['CC']) if os.environ.get('CC') else (
    [shutil.which('cc') or shutil.which('gcc')] if shutil.which('cc') or shutil.which('gcc') else [])


def definition(source, signature):
    start = source.index(signature + ' {')
    end = source.index('\n}', start) + 2
    return source[start:end]


class SourceReselectOwnership(unittest.TestCase):
    def test_verified_reselection_detaches_before_discarding_analysis(self):
        source = (ROOT / 'shared/native/public_selection_registry.c').read_text(encoding='utf-8')
        start = source.index('    if (reselect) {\n        close_owner(')
        end = source.index('    d->personal_available', start)
        branch = source[start:end]
        self.assertLess(branch.index('close_owner(&d->association);'),
                        branch.index('delivery_source_analysis_reset(ctx,d);'))
        self.assertLess(start + branch.index('delivery_source_analysis_reset(ctx,d);'),
                        source.index('snprintf(d->request_id', end))

    @unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
    def test_abandoned_analysis_releases_once_without_changing_original_visitor(self):
        source = (ROOT / 'shared/native/delivery_continuation.c').read_text(encoding='utf-8')
        reset = definition(source, 'static void delivery_source_analysis_reset(VRT_CTX, struct continuation *d)')
        layout = re.search(r'struct continuation \{.*?\n\};', source, re.S).group(0)
        owners = (
            ('public_inventory', 'delivery_public_inventory', 'delivery_inventory_free'),
            ('inventory_manifest', 'inventory_manifest', 'inventory_manifest_free'),
            ('inventory_results', 'inventory_fetch_result', 'inventory_fetch_results_free'),
            ('copy_state', 'delivery_copy_state', 'delivery_copy_state_free'),
            ('script_projection_pending', 'delivery_script_projection', 'delivery_script_projection_free'),
            ('source_frame', 'delivery_source_frame', 'delivery_source_frame_free'),
            ('source_body', 'source_body_admission', 'source_body_free'),
        )
        harness = '''
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
enum delivery_phase { D_CONFLICT, D_RESELECT_READY };
enum public_source_stage { SOURCE_NONE };
enum inline_selection_version { INLINE_NONE };
struct worker { int current; };
struct task { void *owner; uint64_t key; };
struct test_req { struct worker *wrk; };
struct test_ctx { struct test_req *req; };
#define VRT_CTX struct test_ctx *ctx
''' + layout + '''
static unsigned freed[7];
static struct continuation *original;
static struct worker *expected_worker;
static void release(void *value, unsigned index) {
    if (!value) return;
    assert(original->inventory_worker == expected_worker);
    assert(original->association.owner == NULL);
    assert(++freed[index] == 1);
    free(value);
}
'''
        for index, (_, kind, function) in enumerate(owners):
            # This Webuzo baseline's destructors take their owned value only.
            harness += f'static void {function}(struct {kind} *value) {{ '
            harness += f'release(value,{index}); }}\n'
        harness += reset + '''
int main(void) {
    struct worker prior = {0}, current = {1};
    struct test_req req = {&current};
    struct test_ctx context = {&req};
    struct continuation d;
    memset(&d,0,sizeof(d));
    original = &d; expected_worker = &current;
    d.inventory_worker = &prior;
    d.cookie = "actual_session=synthetic-owner";
    d.url = "/original?query=kept";
    d.site = "synthetic-site"; d.host = "example.test";
    d.encoding = "gzip"; d.conditional[0] = "original-validator";
    d.reselect_attempted = 1; d.restart = 4; d.phase = D_CONFLICT;
    strcpy(d.request_id,"abandoned-request");
    d.source_frame_version = 1;
    d.script_projection_present = d.script_source_complete = 1;
'''
        harness += ''.join(f'    d.{field} = malloc(1); assert(d.{field});\n' for field, _, _ in owners)
        harness += '''
    delivery_source_analysis_reset(&context,&d);
'''
        harness += ''.join(f'    assert(!d.{field}); assert(freed[{index}] == 1);\n'
                           for index, (field, _, _) in enumerate(owners))
        harness += '''
    assert(!d.source_frame_version && !d.script_projection_present && !d.script_source_complete);
    assert(!strcmp(d.cookie,"actual_session=synthetic-owner"));
    assert(!strcmp(d.url,"/original?query=kept"));
    assert(!strcmp(d.site,"synthetic-site") && !strcmp(d.host,"example.test"));
    assert(!strcmp(d.encoding,"gzip") && !strcmp(d.conditional[0],"original-validator"));
    assert(d.reselect_attempted == 1 && d.restart == 4 && d.phase == D_CONFLICT);
    assert(!strcmp(d.request_id,"abandoned-request"));
    strcpy(d.request_id,"fresh-selection"); d.phase = D_RESELECT_READY;
    delivery_source_analysis_reset(&context,&d);
    for (unsigned i = 0; i < 7; ++i) assert(freed[i] == 1);
    assert(!strcmp(d.request_id,"fresh-selection") && d.reselect_attempted == 1);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'ownership.c'
            exe = Path(directory) / ('ownership.exe' if os.name == 'nt' else 'ownership')
            file.write_text(harness, encoding='utf-8')
            # The extracted teardown and ownership harness require only C99.
            subprocess.run([*CC, '-std=c99', '-Wall', '-Wextra', '-Werror', str(file), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)
