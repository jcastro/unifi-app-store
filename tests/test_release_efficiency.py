"""Release history, menu discovery and cold-start behavior on real interpreters."""
import io
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest

from gateway import updates as up

ROOT=Path(__file__).resolve().parents[1]


class Window(io.StringIO):
    def __init__(self,text,width):
        super().__init__(text)
        self.width=width

    def read(self,n=-1):
        return super().read(min(n,self.width))


class Catalog(unittest.TestCase):
    def test_fragmented_values_and_trailing_space(self):
        rows=[{},None,True,False,1234,-202,1.78e-30,[],{'body':'A"\\\n[ ], 🌊','id':5}]
        for width in (1,2,3,7,32):
            for ascii_only in (True,False):
                text=' \n'+json.dumps(rows,ensure_ascii=ascii_only)+'\r\n'
                with self.subTest(width=width,ascii=ascii_only):
                    self.assertEqual(list(up.read_releases(Window(text,width))),rows)

    def test_large_notes_and_utf8_boundaries(self):
        for size in (32764,32765,32766,32767,32768,1048576):
            rows=['x'*size+'🌊',{'body':'a"b', 'assets':[1,2]}]
            source=json.dumps(rows,ensure_ascii=False).encode()
            self.assertEqual(list(up.release_rows(source)),rows)

    def test_incomplete_or_extra_data_rejected_at_boundaries(self):
        for bad in ('[{}','[,{}]','[true,,null]','[1, ]','[1e]','[1.]','[{}] []','["abc','[{}]x','[[]] ['):
            for width in (1,7,32768):
                with self.subTest(bad=bad,width=width),self.assertRaises(ValueError):
                    list(up.read_releases(Window(bad,width)))
        with self.assertRaises(ValueError):
            list(up.release_rows(b'[{}]\xff'))


class Menu(unittest.TestCase):
    def test_lazy_dns_and_dashboard_modules(self):
        code="""import sys
sys.path.insert(0,sys.argv[1])
import router
assert 'gateway.lan' not in sys.modules and 'http.client' not in sys.modules
try:router.w.validate_dns([])
except ValueError:pass
else:raise AssertionError('missing validation')
assert 'gateway.lan' in sys.modules
"""
        sp.run([sys.executable,'-IBS','-c',code,str(ROOT)],check=True)

    def features(self,folder):
        src=(ROOT/'gateway/manage').read_text()
        start=src.index('menu_features() {')
        func=src[start:src.index('\n}',start)+2]
        script='set -eu\nC="$1"\n'+func+'\nmenu_features'
        return sp.check_output(['bash','-c',script,'features',str(folder)],text=True).split()

    def test_current_capabilities_once_each(self):
        self.assertCountEqual(self.features(ROOT/'gateway'),[
            'manager','app','unified','catalog','technitium','zerotier','ipv6','movistar','remove','ts-routed','wg-dns'])

    def test_missing_legacy_and_symlinked_managers(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)/'app folder'
            base.mkdir()
            self.assertEqual(self.features(base),[])
            (base/'manage').write_text('    remove-app) lock; old ;;\n')
            (base/'updates.py').write_text('def manager(action): pass\n')
            self.assertCountEqual(self.features(base),['remove','manager'])
            for name in ('manage','updates.py'):
                (base/name).unlink()
                (base/name).symlink_to(ROOT/'gateway'/name)
            self.assertEqual(self.features(base),[])
