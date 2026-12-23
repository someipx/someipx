#!/usr/bin/env python3
"""Check documentation basics: requirement IDs, relative links, referenced paths, and terminology."""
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
# Unambiguous out-of-domain IT-ops, web-backend, inaccurate protocol, AI-jargon, or colloquial terms.
# Checked across README*, doc/**/*.md, and doc/**/diagrams/*.svg (excluding AGENTS.md, which documents the rule).
DISALLOWED_TERMS = [
    (re.compile(r'operations\.md'), 'use runtime.md'),
    (re.compile(r'运维'), 'avoid IT-ops terminology; use 集成与测试 / 运行与故障排查 / 诊断'),
    (re.compile(r'微服务|\bmicroservices?\b', re.I), 'use 本地应用进程 / local application processes'),
    (re.compile(r'心跳续订'), 'SOME/IP-SD has no heartbeat; use 周期续订 / TTL 续订'),
    (re.compile(r'黏包'), 'use TCP 字节流成帧与跨包重组'),
    (re.compile(r'停服'), 'use 停止提供服务 / 撤销提供 / StopOffer'),
    (re.compile(r'容量限流'), 'use 容量上限控制'),
    (re.compile(r'自动化巡检|运维脚本|健康检查脚本|\bplaybooks?\b', re.I), 'avoid SRE/IT-ops phrasing'),
    (re.compile(r'白名单|\bwhitelist\b', re.I), 'use 允许列表 / allowlist'),
    (re.compile(r'长跑|长稳|压测|短压'), 'use 持续运行 / 稳定性测试 / 压力测试'),
    (re.compile(r'强制杀死|强行\s*kill', re.I), 'use 强制终止（SIGKILL）'),
    (re.compile(r'实战技巧'), 'use 常用命令示例 / 常用诊断用法'),
    (re.compile(r'业务概念'), 'use 核心概念'),
    (re.compile(r'整机|\bhost-wide\b', re.I), 'use 本节点 / 节点级 / node-wide'),
    (re.compile(r'热重载|\bhot-reload\b', re.I), 'use 在线更新 / 运行期配置动态更新'),
    (re.compile(r'数据库\s*I/O|\bDB\s+I/O\b', re.I), 'use 文件/存储 I/O 或外设阻塞'),
    (re.compile(r'受权管理|受权控制|只读观察者通道|紧急管理命令'), 'write concretely what is checked and what the command does'),
    (re.compile(r'\bRPC\b'), 'use Method calls / Request-Response (RR)'),
    (re.compile(r'\btelemetry\b', re.I), 'use sensor sampling / metrics'),
]
SVG_DISALLOWED_TERMS = [
    (re.compile(r'>\s*OPS\s*<|\[OPS\]'), 'use CLI / DIAG instead of OPS in diagrams'),
    (re.compile(r'运维|Ops\s*/'), 'avoid IT-ops labels in diagrams'),
    (re.compile(r'业务应用|Business Applications'), 'use 应用程序 / Applications in diagrams'),
]
# PR-001 to PR-065 are in use except PR-017, which the requirements document deliberately leaves out.
EXPECTED_REQUIREMENTS = {f'PR-{number:03d}' for number in range(1, 66)} - {'PR-017'}


def documents():
    paths = [ROOT / 'README.md', ROOT / 'README.zh-CN.md', ROOT / 'AGENTS.md']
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


def diagrams():
    paths = []
    for folder in ['doc/diagrams', 'doc/en/diagrams']:
        paths.extend(sorted((ROOT / folder).glob('*.svg')))
    return paths


def check_terminology(docs, svgs):
    errors = []
    checked = 0
    for path in docs:
        if path.name == 'AGENTS.md':
            continue
        checked += 1
        rel = path.relative_to(ROOT)
        for line_no, line in enumerate(path.read_text().splitlines(), 1):
            for pattern, hint in DISALLOWED_TERMS:
                match = pattern.search(line)
                if match:
                    errors.append(f"{rel}:{line_no}: 不规范表述 {match.group(0)!r}（{hint}）")
    for path in svgs:
        checked += 1
        rel = path.relative_to(ROOT)
        for line_no, line in enumerate(path.read_text().splitlines(), 1):
            for pattern, hint in SVG_DISALLOWED_TERMS:
                match = pattern.search(line)
                if match:
                    errors.append(f"{rel}:{line_no}: 架构图不规范表述 {match.group(0)!r}（{hint}）")
    return errors, checked


def main():
    if not REQUIREMENTS.is_file() or not PROGRESS.is_file():
        print('缺少 doc/requirements.md 或 doc/progress.md', file=sys.stderr)
        return 1
    docs = documents()
    svgs = diagrams()
    missing = [str(path.relative_to(ROOT)) for path in docs if not path.is_file()]
    errors = [f'缺少文档：{path}' for path in missing]
    requirement_errors, requirement_count, listed_count = check_requirement_ids()
    existing_docs = [path for path in docs if path.is_file()]
    link_errors, link_count = check_links(existing_docs)
    path_errors, path_count = check_referenced_paths(existing_docs)
    term_errors, term_files = check_terminology(existing_docs, svgs)
    errors.extend(requirement_errors + link_errors + path_errors + term_errors)
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    print(f'PASS: {requirement_count} product requirements ({listed_count} listed in progress); '
          f'{len(docs)} documents; {link_count} relative links, {path_count} referenced paths, '
          f'and {term_files} docs/diagrams terminology checks valid.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
