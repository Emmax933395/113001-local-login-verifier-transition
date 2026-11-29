"""核对各来源的登记编号和读入约定。"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from inspect_records import inventory, read_source


class SourceTests(unittest.TestCase):
    def test_complete_inventory(self):
        directory = Path(__file__).parent / 'records'
        expected = {
            path.stem: [record['id'] for record in json.loads(path.read_text(encoding='utf-8'))]
            for path in directory.glob('*.json')
        }
        self.assertTrue(expected)
        self.assertEqual(inventory(directory), expected)

    def test_source_selection(self):
        directory = Path(__file__).parent / 'records'
        source = next(directory.glob('*.json'))
        self.assertEqual(inventory(directory, source.stem),
                         {source.stem: [record['id'] for record in read_source(source)]})
        with self.assertRaises(ValueError):
            inventory(directory, 'missing-source')

    def test_duplicate_record(self):
        with TemporaryDirectory() as directory:
            sample = Path(directory) / 'sample.json'
            sample.write_text('[{"id": "once"}, {"id": "once"}]', encoding='utf-8')
            with self.assertRaises(ValueError):
                read_source(sample)
