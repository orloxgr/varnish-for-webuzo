"""Only explicitly selected origin scopes have a concurrency budget."""
import copy
import os
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(os.environ.get('WV_QUALIFIED_PACKAGE_ROOT',Path(__file__).resolve().parents[1]))/'src'))
import origin_admission as admission


class OriginAdmission(unittest.TestCase):
    def test_aliases_share_one_scope_and_no_limit_is_invented(self):
        site=dict(enabled=True,names=['first.test','www.first.test'],origin_concurrency=2)
        config=dict(sites={'a'*32:site,'b'*32:dict(enabled=True,names=['second.test'])})
        text=admission.maps(config)
        self.assertIn(' first.test '+'a'*32+';',text)
        self.assertIn(' www.first.test '+'a'*32+';',text)
        self.assertIn(' default "";',text)
        self.assertEqual(text.count('limit_conn_zone'),1)
        self.assertNotIn('second.test',text)
        self.assertIn('limit_conn wv_origin_'+'a'*32+' 2;',admission.directives(config))
        self.assertIn('limit_conn_status 503;',admission.directives(config))
        self.assertEqual(admission.maps({}),'');self.assertEqual(admission.directives({}),'')
        for value in (0,-1,True,'12',1.5):
            with self.subTest(value=value),self.assertRaises(ValueError):admission.limit(value)
        self.assertIsNone(admission.limit(None));self.assertEqual(admission.limit(1200),1200)

    def test_overlap_preserves_old_aliases_and_zones_without_duplicate_definitions(self):
        before=dict(sites={'a'*32:dict(enabled=True,names=['old.test'],origin_concurrency=2)})
        after=copy.deepcopy(before);after['sites']['a'*32].update(names=['new.test'],origin_concurrency=3)
        text=admission.overlap(before,after)
        self.assertIn('old.test',text);self.assertIn('new.test',text)
        self.assertEqual(text.count('limit_conn_zone'),1)
        after['sites']['a'*32]['origin_concurrency']=None
        self.assertIn('old.test',admission.overlap(before,after))
        self.assertEqual(admission.maps(after),'')


if __name__=='__main__':unittest.main()
