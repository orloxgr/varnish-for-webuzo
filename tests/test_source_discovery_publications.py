"""Run the production source discovery against both guest publication variants.

These compiled function cases do not qualify a complete Varnish/HTTP lifecycle.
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


class SourceDiscoveryPublications(unittest.TestCase):
    @unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
    def test_ticket_only_and_mixed_publications(self):
        registry = (ROOT / 'shared/native/public_selection_registry.c').read_text(encoding='utf-8')
        layout = re.search(r'struct guest_input_publication \{.*?\n\};', registry, re.S).group(0)
        source = (ROOT / 'shared/native/delivery_reuse_runtime.c').read_text(encoding='utf-8')
        start = source.index('static void delivery_reuse_source_discovery(')
        discovery = source[start:source.index('\n}', start) + 2]
        harness = r'''
#include <assert.h>
#include <stddef.h>
#include <string.h>
#define BUCKETS 2
#define VRT_CTX const struct test_ctx *ctx
struct test_ctx { double now; };
struct delivery_reuse_recipe { size_t occurrences; };
''' + layout + r'''
struct continuation { char reuse_publication[65]; size_t occurrences; double public_deadline; };
struct public_declaration { struct guest_input_publication *guest_inputs[BUCKETS]; };
struct reuse_scope { char native_policy[65]; };
static unsigned pruned, published;
static const struct delivery_reuse_recipe *expected;
static double expected_deadline;
static void guest_input_publications_prune(struct guest_input_publication **head, double now) {
    (void)head; assert(now == 10); ++pruned;
}
static int delivery_reuse_publish_recipe(struct continuation *d, struct reuse_scope *scope,
    const struct delivery_reuse_recipe *recipe, double deadline) {
    assert(d->occurrences == 2 && !strcmp(scope->native_policy,"policy"));
    assert(recipe == expected && deadline == expected_deadline);
    ++published; return 1;
}
''' + discovery + r'''
int main(int argc, char **argv) {
    struct test_ctx ctx = {10};
    struct continuation d = {"publication",2,30};
    struct reuse_scope scope = {"policy"};
    struct public_declaration owner;
    struct delivery_reuse_recipe wrong = {1}, valid = {2};
    struct guest_input_publication ticket, mismatch, match;
    memset(&owner,0,sizeof(owner));
    memset(&ticket,0,sizeof(ticket)); memset(&mismatch,0,sizeof(mismatch)); memset(&match,0,sizeof(match));
    assert(argc == 2);
    strcpy(ticket.source_manifest,"publication"); strcpy(ticket.native_policy,"policy");
    ticket.deadline = 40; ticket.public_ticket = "synthetic-public-ticket";
    owner.guest_inputs[0] = &ticket;
    if (!strcmp(argv[1],"mixed")) {
        strcpy(mismatch.source_manifest,"publication"); strcpy(mismatch.native_policy,"policy");
        mismatch.deadline = 25; mismatch.recipe = &wrong;
        strcpy(match.source_manifest,"publication"); strcpy(match.native_policy,"policy");
        match.deadline = 20; match.recipe = &valid;
        ticket.next = &mismatch; mismatch.next = &match;
        expected = &valid; expected_deadline = 20;
    }
    delivery_reuse_source_discovery(&ctx,&d,&owner,&scope);
    assert(owner.guest_inputs[0] == &ticket && !ticket.recipe);
    assert(!strcmp(ticket.public_ticket,"synthetic-public-ticket"));
    assert(published == (expected != NULL));
    assert(pruned == (expected ? 1u : BUCKETS));
    if (expected) {
        published = pruned = 0; d.public_deadline = 15; expected_deadline = 15;
        delivery_reuse_source_discovery(&ctx,&d,&owner,&scope);
        assert(published == 1 && pruned == 1);
    }
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / 'discovery.c'
            exe = Path(directory) / ('discovery.exe' if os.name == 'nt' else 'discovery')
            file.write_text(harness, encoding='utf-8')
            # The extracted function and harness require only C99.
            subprocess.run([*CC, '-std=c99', '-Wall', '-Wextra', '-Werror', str(file), '-o', str(exe)], check=True)
            for case in ('ticket-only', 'mixed'):
                with self.subTest(case=case):
                    result = subprocess.run([str(exe), case], capture_output=True)
                    self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
