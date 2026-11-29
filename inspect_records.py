"""查看本地来源的登记编号，供合成数据对账。"""
import argparse
import json
from pathlib import Path


def read_source(path):
    records = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(records, list):
        raise ValueError(f'{path.name} 应为记录数组')
    seen = set()
    for record in records:
        name = record.get('id') if isinstance(record, dict) else None
        if not isinstance(name, str) or not name or name in seen:
            raise ValueError(f'{path.name} 含无效或重复编号')
        seen.add(name)
    return records


def inventory(directory, source=None):
    files = sorted(directory.glob('*.json'))
    if source is not None:
        files = [path for path in files if path.stem == source]
        if not files:
            raise ValueError(f'没有来源 {source}')
    return {path.stem: [item['id'] for item in read_source(path)] for path in files}


def main():
    parser = argparse.ArgumentParser(description='核对合成登记记录的编号')
    parser.add_argument('--directory', type=Path, default=Path(__file__).parent / 'records')
    parser.add_argument('--source', help='只查看指定来源')
    options = parser.parse_args()
    try:
        print(json.dumps(inventory(options.directory, options.source), ensure_ascii=False, indent=2))
    except (OSError, ValueError) as error:
        parser.exit(2, f'{error}\n')


if __name__ == '__main__':
    main()
