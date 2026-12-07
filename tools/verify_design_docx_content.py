#!/usr/bin/env python3
"""Independent final MD/DOCX body-content audit; no converter import.

Handles the source corpus's headings, paragraphs, lists, block quotes,
pipe tables, code fences, inline code/bold/links, and HTML <br>.
Checks ordered nonempty body/cell paragraphs, table row/cell topology,
and explicit Markdown hyperlink destinations. Whitespace line wrapping
and native list numbering are excluded; visual QA remains mandatory.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from zipfile import ZipFile

NS = {'w': 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'}
W = '{' + NS['w'] + '}'
R = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}'


def normal(text: str) -> str:
    return re.sub(r'\s+', ' ', text).strip()


def inline_content(text: str) -> tuple[str, list[tuple[str, str]]]:
    """Decode visible inline content with a scanner, preserving literals."""
    out, links = [], []
    i = 0
    while i < len(text):
        if text[i] == '\\' and i + 1 < len(text) and text[i + 1] in r'\`*_{}[]()#+-.!|>':
            out.append(text[i + 1]); i += 2; continue
        br = re.match(r'<br\s*/?>', text[i:], re.I)
        if br:
            out.append('\n'); i += len(br[0]); continue
        if text[i] == '`':
            count = len(text[i:]) - len(text[i:].lstrip('`'))
            marker = '`' * count
            end = text.find(marker, i + count)
            if end >= 0:
                out.append(text[i + count:end]); i = end + count; continue
        if text.startswith('**', i):
            end = text.find('**', i + 2)
            if end >= 0:
                value, targets = inline_content(text[i + 2:end])
                out.append(value); links.extend(targets); i = end + 2; continue
        if text[i] == '[':
            mid = text.find('](', i + 1)
            if mid >= 0:
                end, depth = mid + 2, 1
                while end < len(text) and depth:
                    if text[end] == '(': depth += 1
                    if text[end] == ')': depth -= 1
                    if depth: end += 1
                if depth == 0:
                    value, targets = inline_content(text[i + 1:mid])
                    out.append(value); links.extend(targets)
                    links.append((normal(value), text[mid + 2:end])); i = end + 1; continue
        out.append(text[i]); i += 1
    return ''.join(out), links


def table_cells(line: str) -> list[str]:
    """Split unescaped pipes outside code spans; retain escapes for scanner."""
    s = line.strip()
    if s.startswith('|'): s = s[1:]
    if s.endswith('|') and not s.endswith('\\|'): s = s[:-1]
    cells, buf = [], []
    code_count, i = 0, 0
    while i < len(s):
        if s[i] == '\\' and i + 1 < len(s):
            buf.extend([s[i], s[i + 1]]); i += 2; continue
        if s[i] == '`':
            count = len(s[i:]) - len(s[i:].lstrip('`'))
            if code_count == 0: code_count = count
            elif code_count == count: code_count = 0
            buf.append('`' * count); i += count; continue
        if s[i] == '|' and not code_count:
            cells.append(''.join(buf).strip()); buf = []
        else: buf.append(s[i])
        i += 1
    cells.append(''.join(buf).strip())
    return cells


def markdown_body(path: Path) -> tuple[list[str], list[list[int]], list[tuple[str, str]]]:
    lines = path.read_text().splitlines()
    blocks, tables, links = [], [], []
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line or line in ('---', '***'):
            i += 1; continue
        if line.startswith('```'):
            i += 1
            while i < len(lines) and not lines[i].strip().startswith('```'):
                if normal(lines[i]): blocks.append(normal(lines[i]))
                i += 1
            i += 1; continue
        if line.startswith('|') and i + 1 < len(lines):
            divider = table_cells(lines[i + 1])
            if divider and all(re.fullmatch(r':?-{3,}:?', x) for x in divider):
                rows = [table_cells(line)]
                i += 2
                while i < len(lines) and lines[i].strip().startswith('|'):
                    rows.append(table_cells(lines[i])); i += 1
                tables.append([len(row) for row in rows])
                for row in rows:
                    for cell in row:
                        value, targets = inline_content(cell)
                        if normal(value): blocks.append(normal(value))
                        links.extend(targets)
                continue
        if re.match(r'^#{1,6}\s+', line):
            line = re.sub(r'^#{1,6}\s+', '', line)
        elif line.startswith('> '):
            line = line[2:]
        else:
            line = re.sub(r'^(?:[-*]|\d+\.)\s+', '', line)
        value, targets = inline_content(line)
        if normal(value): blocks.append(normal(value))
        links.extend(targets)
        i += 1
    return blocks, tables, links


def word_body(path: Path) -> tuple[list[str], list[list[int]], list[tuple[str, str]]]:
    with ZipFile(path) as z:
        doc = ET.fromstring(z.read('word/document.xml'))
        rels = ET.fromstring(z.read('word/_rels/document.xml.rels'))
    targets = {r.attrib['Id']: r.attrib.get('Target', '') for r in rels}
    body = doc.find('w:body', NS)
    blocks = []
    for p in body.iter(W + 'p'):
        parts = []
        for node in p.iter():
            if node.tag == W + 't': parts.append(node.text or '')
            elif node.tag in (W + 'br', W + 'cr', W + 'tab'): parts.append(' ')
        if normal(''.join(parts)): blocks.append(normal(''.join(parts)))
    tables = []
    for table in body.iter(W + 'tbl'):
        tables.append([len(row.findall('w:tc', NS)) for row in table.findall('w:tr', NS)])
    links = [(normal(''.join(t.text or '' for t in h.iter(W + 't'))),
              targets.get(h.attrib.get(R + 'id'), '')) for h in body.iter(W + 'hyperlink')]
    return blocks, tables, links


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(md: Path, docx: Path) -> dict:
    expected, md_tables, md_links = markdown_body(md)
    actual, word_tables, word_links = word_body(docx)
    missing_links = Counter(target for _, target in md_links) - Counter(target for _, target in word_links)
    # Converters may hyperlink literal HTTP(S) URLs. Every other hyperlink must
    # match the source's label, target, and order; a target multiset alone lets
    # two correct source destinations become attached to the wrong text.
    position, unexpected_links = 0, []
    for label, target in word_links:
        if position < len(md_links) and (label, target) == md_links[position]:
            position += 1
        elif label == target and re.match(r'https?://', target):
            continue
        else:
            unexpected_links.append({'label': label, 'target': target})
    ordered_links_equal = position == len(md_links) and not unexpected_links
    out = {
        'markdown': str(md), 'docx': str(docx),
        'markdown_sha256': digest(md), 'docx_sha256': digest(docx),
        'expected_blocks': len(expected), 'actual_blocks': len(actual),
        'text_blocks_equal': expected == actual,
        'expected_tables': len(md_tables), 'actual_tables': len(word_tables),
        'table_row_cell_topology_equal': md_tables == word_tables,
        'explicit_markdown_links': len(md_links),
        'missing_explicit_hyperlink_targets': dict(missing_links),
        'explicit_hyperlink_labels_targets_and_order_equal': ordered_links_equal,
        'unexpected_nonliteral_hyperlinks': unexpected_links,
    }
    if expected != actual:
        differences = []
        for tag, a1, a2, b1, b2 in difflib.SequenceMatcher(None, expected, actual, autojunk=False).get_opcodes():
            if tag != 'equal':
                differences.append({'kind': tag, 'expected_index': a1, 'actual_index': b1,
                                    'expected': expected[a1:a2], 'actual': actual[b1:b2]})
        out['differences'] = differences
    out['passed'] = (out['text_blocks_equal'] and out['table_row_cell_topology_equal']
                     and not missing_links and ordered_links_equal)
    return out


def self_test() -> dict:
    """Exercise the actual Markdown and OOXML readers with paired destinations."""
    class Markdown:
        def __init__(self, text):
            self.text = text

        def read_text(self):
            return self.text

        def read_bytes(self):
            return self.text.encode()

    class Word(io.BytesIO):
        def read_bytes(self):
            return self.getvalue()

    def example(labels, swapped=False, bare_url=False):
        md_lines = [f'[{labels[0]}](one.md)', f'[{labels[1]}](two.md)']
        entries = [(labels[0], 'two.md' if swapped else 'one.md'),
                   (labels[1], 'one.md' if swapped else 'two.md')]
        if bare_url:
            md_lines.insert(1, 'https://example.test')
            entries.insert(1, ('https://example.test', 'https://example.test'))
        data = Word()
        body = ''.join(f'<w:p><w:hyperlink r:id="r{i}"><w:r><w:t>{label}</w:t></w:r>'
                       '</w:hyperlink></w:p>' for i, (label, _) in enumerate(entries))
        rels = ''.join(f'<Relationship Id="r{i}" Target="{target}"/>'
                       for i, (_, target) in enumerate(entries))
        with ZipFile(data, 'w') as z:
            z.writestr('word/document.xml', '<w:document xmlns:w="' + NS['w']
                       + '" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                       '<w:body>' + body + '</w:body></w:document>')
            z.writestr('word/_rels/document.xml.rels', '<Relationships>' + rels + '</Relationships>')
        data.seek(0)
        return audit(Markdown('\n'.join(md_lines) + '\n'), data)

    cases = [
        ('paired_links_control', example(('One', 'Two')), True),
        ('swapped_link_targets', example(('One', 'Two'), swapped=True), False),
        ('same_label_swapped_targets', example(('Same', 'Same'), swapped=True), False),
        ('literal_url_autolink_control', example(('One', 'Two'), bare_url=True), True),
    ]
    for name, result, expected in cases:
        if result['passed'] != expected:
            raise ValueError('word_link_control_failed: ' + name)
    return {'case_count': len(cases), 'all_expected_results': True,
            'cases': [{'name': name, 'expected_pass': expected, 'matched': True}
                      for name, _, expected in cases]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('root', type=Path, help='Final directory; finds DOCX files and sibling Markdown')
    ap.add_argument('--output', type=Path)
    args = ap.parse_args()
    files = []
    for docx in sorted(args.root.rglob('*.docx')):
        md = docx.with_suffix('.md')
        files.append(audit(md, docx) if md.exists() else {'docx': str(docx), 'passed': False, 'error': 'sibling Markdown missing'})
    result = {'files': files, 'file_count': len(files), 'all_passed': bool(files) and all(x['passed'] for x in files),
              'scope': 'All ordered visible body and table-cell text, table row/cell topology, explicit Markdown hyperlink labels, destinations and order. Native numbering and whitespace wrapping excluded. Does not replace per-page visual QA.'}
    if args.output:
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'file_count': result['file_count'], 'all_passed': result['all_passed'],
                      'failed': [Path(x['docx']).name for x in files if not x['passed']],
                      'output': str(args.output) if args.output else None}, ensure_ascii=False))
    return 0 if result['all_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
