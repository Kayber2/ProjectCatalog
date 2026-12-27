"""Local tests; no GitHub writes or production signing key required."""
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import publish_catalog as pc

class PublicationTest(unittest.TestCase):
    def test_catalog_and_legacy_signature(self):
        doc=json.loads(pc.compile_catalog())
        self.assertTrue(pc.KNOWN.issubset({p['id'] for p in doc['projects']}))
        for project in doc['projects']:
            for media in project['media']:
                asset=pc.ROOT.joinpath(media['url'].removeprefix(pc.BASE))
                self.assertEqual(media['sha256'],pc.digest(asset.read_bytes()))
                self.assertEqual(media['size'],asset.stat().st_size)
        pc.verify((pc.ROOT/'legacy-catalog-v4.json').read_bytes(),(pc.ROOT/'legacy-catalog-v4.json.sig').read_bytes())

    def test_feed_increments_without_editing_sequence_and_rejects_downgrade(self):
        key=Ed25519PrivateKey.generate()
        pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            def release(version):
                tag='v'+version
                return dict(tag_name=tag, published_at='2026-12-27T05:00:00Z',draft=False,prerelease=False,assets=[
                    dict(name=name,browser_download_url=f'https://github.com/Kayber2/RunnerAuto/releases/download/{tag}/{name}',size=1234,digest='sha256:'+'a'*64,state='uploaded')
                    for name in ('RunnerAuto-setup-x64.exe',f'RunnerAuto-{version}-Linux-r25-x86_64.run')])
            with patch.object(pc,'ROOT',root),patch.object(pc,'PUBLIC_KEY',pub),patch.object(pc,'load_key',return_value=key),patch.object(pc.subprocess,'check_output') as api:
                for seq, version in enumerate(('1.4.0','1.4.1'),1):
                    (root/'publication.json').write_text(json.dumps(dict(app_version=version)))
                    api.return_value=json.dumps(release(version)).encode()
                    pc.app_manifest()
                    data=(root/'update.json').read_bytes()
                    pc.verify(data,(root/'update.json.sig').read_bytes())
                    self.assertEqual(seq,json.loads(data)['sequence'])
                (root/'publication.json').write_text('{"app_version":"1.4.0"}')
                api.return_value=json.dumps(release('1.4.0')).encode()
                with self.assertRaisesRegex(ValueError,'downgrade'): pc.app_manifest()
                self.assertEqual(data,(root/'update.json').read_bytes())

    def test_bad_release_digest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            (root/'publication.json').write_text('{"app_version":"1.4.0"}')
            asset=dict(name='RunnerAuto-setup-x64.exe',browser_download_url='https://github.com/Kayber2/RunnerAuto/releases/download/v1.4.0/RunnerAuto-setup-x64.exe',size=1234,state='uploaded')
            release=dict(tag_name='v1.4.0',draft=False,prerelease=False,assets=[asset])
            with patch.object(pc,'ROOT',root),patch.object(pc.subprocess,'check_output',return_value=json.dumps(release).encode()):
                with self.assertRaisesRegex(ValueError,'Unverified'): pc.app_manifest()
                self.assertFalse((root/'update.json').exists())

if __name__=='__main__': unittest.main()
