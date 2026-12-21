#!/usr/bin/env python3
"""Check documentation basics: requirement IDs, relative links and referenced repository paths."""
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENTS = ROOT / 'doc/requirements.md'
PROGRESS = ROOT / 'doc/progress.md'
EN_REQUIREMENTS = ROOT / 'doc/en/requirements.md'
EN_PROGRESS = ROOT / 'doc/en/progress.md'
REQUIREMENT_DEFINITION = re.compile(r'^#{3,4}\s+(PR-\d{3})\b', re.M)
REQUIREMENT_ID = re.compile(r'\bPR-\d{3}\b')
MARKDOWN_LINK = re.compile(r'\[[^\]]*\]\(([^)]+)\)')
CODE_SPAN = re.compile(r'`([^`\n]+)`')
REFERENCED_PATH = re.compile(r'(?:crates|scripts|examples|tests)/')
# PR-001 to PR-065 are in use except PR-017, which the requirements document deliberately leaves out.
EXPECTED_REQUIREMENTS = {f'PR-{number:03d}' for number in range(1, 66)} - {'PR-017'}


def documents():
    paths = [ROOT / 'README.md', ROOT / 'README.zh-CN.md', ROOT / 'AGENTS.md', ROOT / 'AGENTS.zh-CN.md']
    for folder in ['doc', 'doc/user', 'doc/validation', 'doc/en', 'doc/en/user', 'doc/en/validation']:
        paths.extend(sorted((ROOT / folder).glob('*.md')))
    return paths


def check_requirement_pair(requirements_path, progress_path):
    errors = []
    req_rel = requirements_path.relative_to(ROOT)
    prog_rel = progress_path.relative_to(ROOT)
    defined = REQUIREMENT_DEFINITION.findall(requirements_path.read_text())
    duplicated = sorted(ident for ident, count in Counter(defined).items() if count > 1)
    if duplicated:
        errors.append(f'{req_rel} 重复定义需求：{", ".join(duplicated)}')
    missing = sorted(EXPECTED_REQUIREMENTS - set(defined))
    if missing:
        errors.append(f'{req_rel} 缺少需求定义：{", ".join(missing)}')
    unexpected = sorted(set(defined) - EXPECTED_REQUIREMENTS)
    if unexpected:
        errors.append(f'{req_rel} 含 PR-001～PR-065 之外的需求编号：{", ".join(unexpected)}')
    listed = set(REQUIREMENT_ID.findall(progress_path.read_text()))
    missing = sorted(EXPECTED_REQUIREMENTS - listed)
    if missing:
        errors.append(f'{prog_rel} 缺少需求编号：{", ".join(missing)}')
    unexpected = sorted(listed - EXPECTED_REQUIREMENTS)
    if unexpected:
        errors.append(f'{prog_rel} 含未定义的需求编号：{", ".join(unexpected)}')
    return errors, len(defined), len(listed)


def check_requirement_ids():
    errors, req_count, listed_count = check_requirement_pair(REQUIREMENTS, PROGRESS)
    if EN_REQUIREMENTS.is_file() and EN_PROGRESS.is_file():
        en_errors, _, _ = check_requirement_pair(EN_REQUIREMENTS, EN_PROGRESS)
        errors.extend(en_errors)
    return errors, req_count, listed_count


def check_links(docs):
    errors = []
    checked = 0
    for path in docs:
        for raw in MARKDOWN_LINK.findall(path.read_text()):
            href = raw.strip().split(' "', 1)[0].strip().strip('<>')
            parsed = urlsplit(href)
            if parsed.scheme or href.startswith('//') or not parsed.path:
                continue
            checked += 1
            target = (path.parent / unquote(parsed.path)).resolve()
            if not target.exists():
                errors.append(f'{path.relative_to(ROOT)} 的相对链接不存在：{raw.strip()}')
    return errors, checked


def check_referenced_paths(docs):
    errors = []
    checked = 0
    seen = set()
    for path in docs:
        for text in CODE_SPAN.findall(path.read_text()):
            candidate = text.strip()
            if not REFERENCED_PATH.match(candidate) or ' ' in candidate or '*' in candidate:
                continue
            # Allow exact paths and paths annotated with a line number.
            candidate = re.sub(r'[:#]L?\d+(?:-L?\d+)?$', '', candidate)
            key = (path, candidate)
            if key in seen:
                continue
            seen.add(key)
            checked += 1
            if not (ROOT / candidate).exists():
                errors.append(f'{path.relative_to(ROOT)} 引用的仓库路径不存在：{candidate}')
    return errors, checked


def main():
    if not REQUIREMENTS.is_file() or not PROGRESS.is_file():
        print('缺少 doc/requirements.md 或 doc/progress.md', file=sys.stderr)
        return 1
    docs = documents()
    missing = [str(path.relative_to(ROOT)) for path in docs if not path.is_file()]
    errors = [f'缺少文档：{path}' for path in missing]
    requirement_errors, requirement_count, listed_count = check_requirement_ids()
    link_errors, link_count = check_links([path for path in docs if path.is_file()])
    path_errors, path_count = check_referenced_paths([path for path in docs if path.is_file()])
    errors.extend(requirement_errors + link_errors + path_errors)
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    print(f'PASS: {requirement_count} product requirements ({listed_count} listed in progress); '
          f'{len(docs)} documents; {link_count} relative links and {path_count} referenced paths valid.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
